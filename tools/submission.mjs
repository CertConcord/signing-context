import assert from 'node:assert/strict';
import {isDeepStrictEqual} from 'node:util';
import {isSendingTime, checkAuthorizationRequest, checkAuthorizationUse} from './authorization.mjs';
import {readCredentialInfo, readServiceInfo} from './discovery.mjs';
import {infoFault} from './issuer.mjs';
import {checkTokenUse, readAuthorizationAnswer, readTokenReply} from './oauthanswer.mjs';
import {checkOAuthAuthorizationRequest, unread} from './oauthrequest.mjs';
import {authorizationParameters, checkPushedAuthorizationRequest, checkPushedRequest, pushedUnread, readPushedReply} from './pushed.mjs';
import {renewalMethod, runAuthorization} from './renewal.mjs';
import {isRevocation} from './revocation.mjs';
import {checkServerSupport} from './serversupport.mjs';
import {isObject} from './serviceinfo.mjs';
import {attributeResults, checkSignRequest} from './signresult.mjs';
import {checkTokenRequest} from './tokenrequest.mjs';
import {checkValidity} from './validity.mjs';

// Before the client submits a signatures/signHash request it runs its checks in one order over one record. Each check alone takes
// its inputs from the caller, so two of them can be given different requests and both pass. record holds, once each, what the
// client sent and received for this signature:
//   infoRequest, infoReply     the credentials/info request, and its reply as HTTP status and body
//   serviceReply               the reply to info
//   document                   the document bytes in canonical base64
//   signRequest                the signatures/signHash request to be submitted
//   settings, clientIdLookup   OPTIONAL client settings: the object that the certificate selection takes, and a Boolean
//   bearer                     OPTIONAL: the access token that the client puts after "Bearer " in the Authorization header of that request
//   earlier                    OPTIONAL: an array of the signatures/signHash requests that the client has already sent under the same
//                              authorization event, a renewal included, in their order
//   revocation                 OPTIONAL: the request of the client to revoke the token, as in revocation.mjs. Only method and sentAt are read
//   explicit                   request, the credentials/authorize request, and exchanges, the method, sentAt and reply of that request
//                              and of each credentials/authorizeCheck request after it, then of each credentials/extendTransaction
//                              request, which also has its request, in their order; or
//   oauth2code                 parameters, answer, tokenRequest, sentAt and reply, as in oauthanswer.mjs and tokenrequest.mjs. When the
//                              request was pushed, parameters is the query with the request_uri, and pushed has the parameters, sentAt
//                              and reply of the pushed request and authorizeSentAt, as in pushed.mjs. server, when present, is the
//                              authorization server of the request, as in issuer.mjs
// now is the time of the submission in whole seconds of the trusted clock, the same in every step that needs it. The steps, each
// with the result that lets the next one run:
//   record                 the form above, with exactly one of explicit and oauth2code; pushed, when present, is an object
//   credential-info        readCredentialInfo: selected
//   validity               checkValidity: valid
//   service-info           readServiceInfo: supported
//   sign-request           checkSignRequest: ready, with the member cms of the record when it has one. A result of its steps on the attributes is reported only when every
//                          later step passes, so it hides none of their results
//   pushed-request         pushed: checkPushedRequest: requestable, then checkServerSupport with the info body: supported
//   pushed-reply           pushed: readPushedReply: request-pushed
//   authorization-request  checkAuthorizationRequest or checkOAuthAuthorizationRequest: requestable; each refuses the auth/mode of the other.
//                          After the second checkServerSupport as above. With pushed: checkPushedAuthorizationRequest, and every later step takes the pushed parameters
//   authorization-reply    explicit: runAuthorization: authorized. The last exchange before a renewal gave the SAD, and every renewal
//                          follows its rules; a lost or refused one leaves the SAD that the client held
//   authorization-answer   oauth2code: readAuthorizationAnswer: code-received, after server, when present, agreed with the info body
//   token-request          oauth2code: checkTokenRequest: requestable
//   token-reply            oauth2code: readTokenReply: authorized, for a token request that was not sent after now, and not before
//                          authorizeSentAt with pushed, else time-unavailable
//   authorization-use      checkAuthorizationUse or checkTokenUse: usable. Then no revocation was sent at or before now, else
//                          authorization-revoked, whatever its reply was; a later one does not count. Then earlier is absent or empty, else authorization-used: the
//                          authorization is for one signature, and the client cannot see whether an earlier request was signed. The
//                          one exception is a repeated request of section 4 of the draft, which returns the state of the first and
//                          signs nothing: clientIdLookup is true, the mode is "A", and every earlier request is this one but for its SAD
//   signing-authorization  bearer, when present, has the form of a bearer token (RFC 6750 section 2.1), else signing-bearer-invalid. Then
//                          the SAD of the signing request is a string, else signing-authorization-missing, and the one that was granted,
//                          else signing-authorization-mismatch: for explicit the last SAD that was granted, for oauth2code the access_token.
//                          For oauth2code an absent SAD passes, because the token can be sent in the Authorization header, but not when
//                          clientIdLookup is true and the mode is "A": section 4 of the draft then requires it. When it is absent and
//                          bearer is present, bearer is the access_token that was granted, else signing-authorization-missing: with an
//                          access token of scope "service" there, CSC section 11.13 requires the SAD.
// The first step with another result ends the check with the name of the step and that result, and nothing else. No step takes
// the result of an earlier check from the caller; the expiry comes from the replies in the record.
// Submittable does not say that the record is what was sent and received, that the service accepts the request or that the
// authorization is unspent, and without earlier not even that the client has not used it.
// A reply that does not name its request, such as one with a SAD, is not shown to belong to it;
// the last step finds one of another authorization only when the signing request carries a different value. Without bearer the
// record does not say what the Authorization header holds, and that is not checked. A client cannot see the scope of a token, so a
// pass does not show the scope of bearer. The last step reads bearer and the SAD of the signing request only after all others have
// passed. It only compares them, and no secret is parsed, kept or returned. The chain check is no step, because its result does not
// change the certificate selection.
const base64 = s => typeof s === 'string' && Buffer.from(s, 'base64').toString('base64') === s;
const optional = (o, name, valid) => !Object.hasOwn(o, name) || valid(o[name]);
const isBoolean = x => typeof x === 'boolean';
export const cmsOf = record => Object.hasOwn(record, 'cms') ? {cms: record.cms} : {};
const isObjectList = x => Array.isArray(x) && [...x].every(isObject);

// The first exchange is the credentials/authorize request. After it come credentials/authorizeCheck requests, then renewals.
const explicitForm = o => Array.isArray(o?.exchanges) && o.exchanges[0]?.method === 'credentials/authorize' &&
  o.exchanges.every((x, i, all) => i === 0 || x?.method === renewalMethod || x?.method === 'credentials/authorizeCheck' && all[i - 1].method !== renewalMethod);

// Whether two signing requests have the same members with the same values. The order of members does not count, an absent member is
// not the same as one with its default value, and SAD is left out and not read, because a renewal changes it.
const compared = request => Object.keys(request).filter(k => k !== 'SAD');
// Parsed JSON is compared with a stack of its own, so that no depth of nesting ends the check.
function sameValue(a, b) {
  const todo = [[a, b]];
  while (todo.length > 0) {
    const [x, y] = todo.pop();
    if (Object.is(x, y)) continue;
    if (x === null || y === null || typeof x !== 'object' || typeof y !== 'object' || Array.isArray(x) !== Array.isArray(y)) return false;
    const keys = Object.keys(x);
    if (keys.length !== Object.keys(y).length || !keys.every(k => Object.hasOwn(y, k))) return false;
    for (const k of keys) todo.push([x[k], y[k]]);
  }
  return true;
}
export const isRepeated = (a, b) => compared(a).length === compared(b).length && compared(a).every(k => Object.hasOwn(b, k) && sameValue(a[k], b[k]));

// The result of the check of the use, or authorization-revoked or authorization-used. No reply to an earlier request is asked for: none shows that the
// service did not sign.
function unused(got, {earlier = [], signRequest, clientIdLookup, revocation}, now) {
  if (got.result !== 'usable') return got;
  if (revocation && revocation.sentAt <= now) return {result: 'authorization-revoked'};
  if (earlier.length === 0) return got;
  return clientIdLookup === true && signRequest.operationMode === 'A' && earlier.every(x => isRepeated(x, signRequest)) ? got : {result: 'authorization-used'};
}

const isBearerToken = s => typeof s === 'string' && /^[A-Za-z0-9\-._~+/]+=*$/.test(s);

// Whether the signing request, or the header of the record beside it, carries the authorization that was granted, as a result name.
function carriedAuthorization(record, granted, required) {
  const {signRequest} = record, hasBearer = Object.hasOwn(record, 'bearer');
  if (hasBearer && !isBearerToken(record.bearer)) return 'signing-bearer-invalid';
  if (!required && !Object.hasOwn(signRequest, 'SAD')) return !hasBearer || record.bearer === granted ? 'carried' : 'signing-authorization-missing';
  const {SAD} = signRequest;
  if (typeof SAD !== 'string') return 'signing-authorization-missing';
  return SAD === granted ? 'carried' : 'signing-authorization-mismatch';
}

export function checkSubmission(record, now) {
  if (!isObject(record) || !base64(record.document) || !optional(record, 'settings', isObject) || !optional(record, 'clientIdLookup', isBoolean) || !optional(record, 'earlier', isObjectList) || !optional(record, 'revocation', isRevocation)) return {step: 'record', result: 'record-malformed'};
  const usesToken = Object.hasOwn(record, 'oauth2code');
  if (Object.hasOwn(record, 'explicit') === usesToken) return {step: 'record', result: 'record-authorization-invalid'};
  const {infoRequest, infoReply, serviceReply, document, signRequest, settings, clientIdLookup, explicit, oauth2code} = record;
  const usesPush = usesToken && isObject(oauth2code) && Object.hasOwn(oauth2code, 'pushed'), pushed = usesPush ? oauth2code.pushed : null;
  if (usesToken ? !isObject(oauth2code) || usesPush && !isObject(pushed) : !explicitForm(explicit)) return {step: 'record', result: 'record-authorization-invalid'};
  let expiresAt, granted;
  const common = [
    ['credential-info', 'selected', () => readCredentialInfo(infoRequest, infoReply, settings)],
    ['validity', 'valid', () => checkValidity(infoRequest, infoReply.body, now, settings)],
    ['service-info', 'supported', () => readServiceInfo(serviceReply, signRequest)],
    ['sign-request', 'ready', () => checkSignRequest({request: infoRequest, response: infoReply.body, credentialID: infoRequest.credentialID, document, settings, clientIdLookup, now, ...cmsOf(record)}, signRequest)]
  ];
  // What the client asked for. Read only after the step on the request that has it.
  const asked = () => usesPush ? authorizationParameters(pushed.parameters) : oauth2code.parameters;
  const server = usesToken && Object.hasOwn(oauth2code, 'server') ? oauth2code.server ?? null : undefined;
  // The result of the check of a request, or what the service says against it.
  const supported = (got, parameters) => {
    const {result} = got.result === 'requestable' ? checkServerSupport(serviceReply.body, parameters, server) : got;
    return result === 'supported' ? got : {result};
  };
  const path = usesToken ? [
    ...(usesPush ? [['pushed-request', 'requestable', () => supported(checkPushedRequest(infoReply.body, signRequest, pushed.parameters), pushed.parameters)],
      ['pushed-reply', 'request-pushed', () => readPushedReply(pushed, pushed.reply)],
      ['authorization-request', 'requestable', () => checkPushedAuthorizationRequest(pushed, pushed.reply, oauth2code.parameters, pushed.authorizeSentAt)]]
      : [['authorization-request', 'requestable', () => supported(checkOAuthAuthorizationRequest(infoReply.body, signRequest, oauth2code.parameters), oauth2code.parameters)]]),
    ['authorization-answer', 'code-received', () => {
      const fault = infoFault(serviceReply.body, server);
      return fault ? {result: fault} : readAuthorizationAnswer(asked(), oauth2code.answer, server);
    }],
    ['token-request', 'requestable', () => checkTokenRequest(asked(), oauth2code.answer, oauth2code.tokenRequest, server)],
    ['token-reply', 'authorized', () => isSendingTime(oauth2code.sentAt) && (oauth2code.sentAt > now || usesPush && isSendingTime(pushed.authorizeSentAt) && oauth2code.sentAt < pushed.authorizeSentAt) ? {result: 'time-unavailable'} : readTokenReply({parameters: asked(), sentAt: oauth2code.sentAt}, oauth2code.reply)],
    ['authorization-use', 'usable', () => unused(checkTokenUse({parameters: asked(), expiresAt}, signRequest, now), record, now)],
    ['signing-authorization', 'carried', () => ({result: carriedAuthorization(record, oauth2code.reply.body.access_token, clientIdLookup === true && signRequest.operationMode === 'A')})]
  ] : [
    ['authorization-request', 'requestable', () => checkAuthorizationRequest(infoReply.body, signRequest, explicit.request)],
    ['authorization-reply', 'authorized', () => {
      const got = runAuthorization(explicit.exchanges, signRequest, now);
      granted = got.granted;
      return got;
    }],
    ['authorization-use', 'usable', () => unused(checkAuthorizationUse({request: explicit.request, expiresAt}, signRequest, now), record, now)],
    ['signing-authorization', 'carried', () => ({result: carriedAuthorization(record, explicit.exchanges[granted].reply.body.SAD, true)})]
  ];
  let last = {result: 'submittable'};
  for (const [step, pass, run] of [...common, ...path]) {
    const got = run();
    if (attributeResults.has(got.result)) last = {step, result: got.result};
    else if (got.result !== pass) return {step, result: got.result};
    expiresAt = got.expiresAt;
  }
  return last;
}

// The existing functions on the same inputs, written out for the replay: every step before the one that is named passes, and that
// one gives the result that is returned. The last step has no function of its own outside this module.
export function alone(record, now) {
  const {infoRequest: q, infoReply, signRequest: s, explicit: e, oauth2code: o} = record, body = infoReply?.body;
  const held = {request: q, response: body, credentialID: q?.credentialID, document: record.document, settings: record.settings, clientIdLookup: record.clientIdLookup, now, ...cmsOf(record)};
  const p = o?.pushed, sent = () => p ? authorizationParameters(p.parameters) : o.parameters;
  // Two functions in one step: the second runs after the first has passed.
  const both = (got, parameters) => got.result !== 'requestable' ? got : {result: checkServerSupport(record.serviceReply.body, parameters, o.server).result.replace(/^supported$/, 'requestable')};
  const authorized = () => o ? isSendingTime(o.sentAt) && (o.sentAt > now || p && isSendingTime(p.authorizeSentAt) && o.sentAt < p.authorizeSentAt) ? {result: 'time-unavailable'} : readTokenReply({parameters: sent(), sentAt: o.sentAt}, o.reply) : runAuthorization(e.exchanges, s, now);
  return new Map([
    ['credential-info', ['selected', () => readCredentialInfo(q, infoReply, record.settings)]],
    ['validity', ['valid', () => checkValidity(q, body, now, record.settings)]],
    ['service-info', ['supported', () => readServiceInfo(record.serviceReply, s)]],
    ['sign-request', ['ready', () => checkSignRequest(held, s)]],
    ...(p ? [['pushed-request', ['requestable', () => both(checkPushedRequest(body, s, p.parameters), p.parameters)]], ['pushed-reply', ['request-pushed', () => readPushedReply(p, p.reply)]]] : []),
    ['authorization-request', ['requestable', () => p ? checkPushedAuthorizationRequest(p, p.reply, o.parameters, p.authorizeSentAt) : o ? both(checkOAuthAuthorizationRequest(body, s, o.parameters), o.parameters) : checkAuthorizationRequest(body, s, e.request)]],
    ...(o ? [['authorization-answer', ['code-received', () => {const fault = infoFault(record.serviceReply.body, o.server); return fault ? {result: fault} : readAuthorizationAnswer(sent(), o.answer, o.server);}]],
      ['token-request', ['requestable', () => checkTokenRequest(sent(), o.answer, o.tokenRequest, o.server)]],
      ['token-reply', ['authorized', authorized]]] : [['authorization-reply', ['authorized', authorized]]]),
    ['authorization-use', ['usable', () => unused(o ? checkTokenUse({parameters: sent(), expiresAt: authorized().expiresAt}, s, now)
      : checkAuthorizationUse({request: e.request, expiresAt: authorized().expiresAt}, s, now), record, now)]]
  ]);
}

const recordNames = ['infoRequest', 'infoReply', 'serviceReply', 'document', 'cms', 'signRequest', 'settings', 'clientIdLookup', 'earlier', 'revocation', 'explicit', 'oauth2code'];
const tokenNames = ['grant_type', 'client_id', 'code', 'redirect_uri', 'code_verifier', 'authorization_details', 'refresh_token', 'scope', 'code_challenge', 'code_challenge_method'];
const bodyNames = ['access_token', 'token_type', 'expires_in', 'scope', 'credentialID', 'authorization_details'];
// Makes values that no check reads throw: bearer and the SAD of the signing request unless the case reaches the last step, a SAD beside a 202, a
// handle beside another status, authentication values, client secrets, and every other member
// of the record, of its requests, of the revocation, of the earlier requests (only their SAD when they are compared),
// of the exchanges and of the replies but the two info bodies. A result or time of an earlier check that
// a caller puts there is so not read.
export function seal(record, reachesLast, readsEarlier = false) {
  const trap = (o, k) => Object.defineProperty(o, k, {enumerable: true, get() {throw new Error('secret read');}});
  const members = (o, closed) => {for (const k of isObject(o) ? Object.keys(o) : []) if (closed(k)) trap(o, k);};
  const pairs = (list, closed) => {for (const p of Array.isArray(list) ? list : []) if (Array.isArray(p) && closed(p[0])) trap(p, 1);};
  members(record, k => !recordNames.includes(k) && !(reachesLast && k === 'bearer'));
  if (!isObject(record)) return record;
  const {signRequest, explicit: e, oauth2code: o} = record;
  const other = (o, ...names) => members(o, k => !names.includes(k)), list = x => Array.isArray(x) ? x : [];
  other(record.infoRequest, 'credentialID', 'certificates', 'certInfo', 'authInfo');
  other(record.infoReply, 'status', 'body');
  other(record.serviceReply, 'status', 'body');
  other(record.revocation, 'method', 'sentAt');
  const all = readsEarlier && record.clientIdLookup === true && signRequest?.operationMode === 'A' && list(record.earlier).length > 0;
  members(signRequest, k => k === 'SAD' ? !reachesLast : !all && !['credentialID', 'hashes', 'signAlgo', 'operationMode', 'clientData', 'validity_period', 'response_uri'].includes(k));
  for (const x of list(record.earlier)) members(x, k => k === 'SAD' || !all);
  other(e, 'request', 'exchanges');
  other(e?.request, 'credentialID', 'numSignatures', 'hashes', 'authData');
  for (const x of list(e?.request?.authData)) members(x, k => k === 'value');
  for (const x of list(e?.exchanges)) {
    other(x, 'method', 'sentAt', 'reply', ...(x?.method === renewalMethod ? ['request'] : []));
    if (x?.method === renewalMethod) other(x.request, 'credentialID', 'hashes', 'SAD');
    other(x?.reply, 'status', 'body');
    other(x?.reply?.body, ...({200: ['SAD', 'expiresIn'], 202: ['handle']}[x?.reply?.status] ?? []));
  }
  other(o?.reply, 'status', 'body');
  other(o?.reply?.body, ...bodyNames);
  other(o, 'parameters', 'answer', 'tokenRequest', 'sentAt', 'reply', 'pushed', 'server');
  other(o?.server, 'issuer', 'issSupported');
  other(o?.pushed, 'parameters', 'sentAt', 'reply', 'authorizeSentAt');
  pairs(o?.pushed?.parameters, n => pushedUnread.includes(n));
  other(o?.pushed?.reply, 'status', 'body');
  other(o?.pushed?.reply?.body, ...(o?.pushed?.reply?.status === 201 ? ['request_uri', 'expires_in'] : []));
  pairs(o?.parameters, n => unread.includes(n));
  pairs(o?.answer, n => !['state', 'code', 'error', ...(isObject(o) && Object.hasOwn(o, 'server') ? ['iss'] : [])].includes(n));
  pairs(o?.tokenRequest, n => !tokenNames.includes(n));
  return record;
}

// Replays submission-cases.json. A record names the case of signhash-result-cases.json that gives its credentials/info body, document
// and signing request, and the case of service-info-cases.json that gives the info body. A case takes a record, replaces the members
// in take by those of another record, then sets and removes the members at the given paths.
export function replaySubmissionCases(doc, resultDoc, serviceDoc, certKeyDoc, ekuDoc) {
  const {build, find} = replayRecords(doc, doc.records, resultDoc, serviceDoc, certKeyDoc);
  // Values that JSON cannot write.
  const check = (more, now = doc.now) => checkSubmission({...build('explicit'), ...more}, now);
  assert.deepEqual(checkSubmission(undefined, doc.now), {step: 'record', result: 'record-malformed'}, 'not JSON: record');
  for (const name of ['document', 'settings', 'clientIdLookup']) assert.deepEqual(check({[name]: undefined}), {step: 'record', result: 'record-malformed'}, 'not JSON: ' + name);
  assert.deepEqual(check({oauth2code: undefined}), {step: 'record', result: 'record-authorization-invalid'}, 'not JSON: oauth2code');
  assert.deepEqual(check({explicit: undefined}), {step: 'record', result: 'record-authorization-invalid'}, 'not JSON: explicit');
  for (const now of [NaN, Infinity, BigInt(doc.now)]) assert.deepEqual(check({}, now), {step: 'validity', result: 'time-unavailable'}, 'not JSON: now');
  // The settings reach each check that takes them. The certificate has the key of the record and a purpose that needs the setting.
  const {settings, certificate} = find(ekuDoc, 'example-purpose-in-list'), {infoReply} = build('explicit');
  infoReply.body.cert.certificates = [ekuDoc.certificates[certificate.variant].der];
  assert.deepEqual(check({infoReply, settings}), {result: 'submittable'}, 'settings');
  assert.deepEqual(check({infoReply}), {step: 'credential-info', result: 'eku-not-document-signing'}, 'no settings');
  for (const [rule, n] of [['mixed', 21], ['mode', 5], ['limit', 4], ['record', 34], ['step', 30], ['time', 16], ['not-read', 12], ['order', 13]]) assert.equal(doc.cases.filter(c => c.rule === rule).length, n, rule);
  return doc.cases.length;
}

// Replays signing-authorization-cases.json, which has records of its own beside those of submission-cases.json.
export function replaySigningAuthorizationCases(doc, submissionDoc, resultDoc, serviceDoc, certKeyDoc) {
  const {build} = replayRecords(doc, {...submissionDoc.records, ...doc.records}, resultDoc, serviceDoc, certKeyDoc);
  // Values that JSON cannot write.
  for (const [name, granted] of [['explicit', 'placeholder-sad-1'], ['token-as-sad', 'placeholder-token-1']]) {
    for (const SAD of [undefined, new String(granted)]) {
      const record = build(name);
      assert.deepEqual(checkSubmission({...record, signRequest: {...record.signRequest, SAD}}, doc.now), {step: 'signing-authorization', result: 'signing-authorization-missing'}, 'not JSON: SAD of ' + name);
    }
  }
  for (const [rule, n] of [['accepted', 13], ['missing', 13], ['mismatch', 23], ['order', 4]]) assert.equal(doc.cases.filter(c => c.rule === rule).length, n, rule);
  return doc.cases.length;
}

// Replays the record cases of renewal-cases.json, which has records of its own beside those of submission-cases.json.
export function replayRenewalRecordCases(doc, submissionDoc, resultDoc, serviceDoc, certKeyDoc) {
  replayRecords(doc, {...submissionDoc.records, ...doc.records}, resultDoc, serviceDoc, certKeyDoc);
  return doc.cases.length;
}

// Replays signing-bearer-cases.json, with the values of bearer that JSON cannot write.
export function replaySigningBearerCases(doc, resultDoc, serviceDoc, certKeyDoc) {
  const {build} = replayRecords(doc, doc.records, resultDoc, serviceDoc, certKeyDoc);
  for (const name of Object.keys(doc.records)) for (const bearer of [undefined, new String('placeholder-token-1')])
    assert.deepEqual(checkSubmission({...build(name), bearer}, doc.now), {step: 'signing-authorization', result: 'signing-bearer-invalid'}, 'not JSON: bearer of ' + name);
  return doc.cases.length;
}

// Replays earlier-request-cases.json, with the values of earlier that JSON cannot write.
export function replayEarlierRequestCases(doc, resultDoc, serviceDoc, certKeyDoc) {
  const {build} = replayRecords(doc, doc.records, resultDoc, serviceDoc, certKeyDoc);
  for (const name of Object.keys(doc.records)) for (const earlier of [undefined, new Array(1)])
    assert.deepEqual(checkSubmission({...build(name), earlier}, doc.now), {step: 'record', result: 'record-malformed'}, 'not JSON: earlier of ' + name);
  const record = build('explicit-lookup'), {signRequest} = record;
  assert.deepEqual(checkSubmission({...record, signRequest: {...signRequest, a: undefined}, earlier: [{...signRequest, b: undefined}]}, doc.now), {step: 'authorization-use', result: 'authorization-used'}, 'not JSON: another member that is undefined');
  return doc.cases.length;
}

// Replays authorization-form-cases.json: single calls of the checks of the oauth2/authorize request, its answer and the replies.
export function replayAuthorizationFormCases(doc) {
  const functions = {checkOAuthAuthorizationRequest, checkPushedAuthorizationRequest, checkPushedRequest, infoFault, readAuthorizationAnswer, readPushedReply, readTokenReply, checkTokenUse};
  const ids = new Set();
  for (const c of doc.cases) {
    assert(!ids.has(c.id), c.id);
    ids.add(c.id);
    const args = structuredClone(c.arguments);
    // The value of a code_verifier outside the token request is never read.
    for (const p of c.check === 'checkPushedRequest' ? args[2] : []) if (p[0] === 'code_verifier') Object.defineProperty(p, 1, {enumerable: true, get() {throw new Error('secret read');}});
    assert.deepEqual(named(c.id, () => functions[c.check](...args)), c.expect, c.id);
  }
  return doc.cases.length;
}

// Replays request-object-cases.json. Each list of parameters goes into the named record and through every function that takes
// them, and all give the one result; the cases are records. A value that must not be read throws.
export function replayRequestObjectCases(doc, submissionDoc, resultDoc, serviceDoc, certKeyDoc) {
  const {build} = replayRecords(doc, submissionDoc.records, resultDoc, serviceDoc, certKeyDoc), ids = new Set(doc.cases.map(c => c.id));
  for (const c of doc.requests) {
    assert(!ids.has(c.id), c.id);
    ids.add(c.id);
    const record = build(c.record);
    record.oauth2code.parameters = structuredClone(c.parameters);
    const {infoReply: {body}, signRequest: s, oauth2code: o} = seal(record, true), auth = c.auth ?? body.auth;
    assert.deepEqual(checkOAuthAuthorizationRequest({...body, auth}, s, o.parameters), {result: c.expect}, c.id);
    if (c.auth) continue;
    const all = [readAuthorizationAnswer(o.parameters, o.answer), checkTokenRequest(o.parameters, o.answer, o.tokenRequest), readTokenReply({parameters: o.parameters, sentAt: o.sentAt}, o.reply),
      checkTokenUse({parameters: o.parameters, expiresAt: doc.now + 1}, s, doc.now)].map(x => x.result);
    assert.deepEqual(all, c.expect === 'requestable' ? ['code-received', 'requestable', 'authorized', 'usable'] : Array(4).fill(c.expect), c.id + ' after the request');
  }
  return doc.requests.length + doc.cases.length;
}

// Names the case when a check throws, for example because it read a value that it must not read.
function named(id, run) {
  try {return run();} catch (e) {throw new Error(e.message + ': ' + id, {cause: e});}
}

export function replayRecords(doc, records, resultDoc, serviceDoc, certKeyDoc) {
  const ids = new Set(), find = (d, id) => {const c = d.cases.find(x => x.id === id); assert(c, id); return c;};
  const build = name => {
    const {base, service, auth, ...own} = structuredClone(records[name]), b = structuredClone(find(resultDoc, base));
    const {response} = b.held;
    response.cert.certificates = response.cert.certificates.map(x => certKeyDoc.certificates[x.certificate].der);
    return {infoReply: {status: 200, body: {...response, auth}}, serviceReply: {status: 200, body: structuredClone(find(serviceDoc, service).info)},
      document: b.held.document, ...own, signRequest: {...b.signRequest, ...own.signRequest}};
  };
  const parent = (o, path) => path.slice(0, -1).reduce((x, k) => x[k], o);
  const passed = name => assert.deepEqual(checkSubmission(seal(build(name), true), doc.now), {result: 'submittable'}, name);
  // Every record passes on its own, so in a mixed case each part comes from a record that passes.
  for (const name of Object.keys(records)) passed(name);
  for (const c of doc.cases) {
    assert(!ids.has(c.id), c.id);
    ids.add(c.id);
    let record = build(c.record);
    for (const [path, name] of c.take ?? []) parent(record, path)[path.at(-1)] = path.reduce((x, k) => x[k], build(name));
    for (const [path, value] of c.set ?? []) {
      if (path.length === 0) record = value;
      else parent(record, path)[path.at(-1)] = value;
    }
    for (const path of c.remove ?? []) {
      assert(Object.hasOwn(parent(record, path), path.at(-1)), c.id);
      delete parent(record, path)[path.at(-1)];
    }
    const last = (c.expect.step ?? 'signing-authorization') === 'signing-authorization';
    seal(record, last, last || c.expect.result === 'authorization-used');
    const now = Object.hasOwn(c, 'now') ? c.now : doc.now, got = named(c.id, () => checkSubmission(record, now));
    assert(!JSON.stringify(got).includes('placeholder'), c.id + ' returns a secret');
    assert.deepEqual(got, c.expect, c.id);
    if (got.step === 'record') continue;
    for (const [step, [pass, run]] of alone(record, now)) {
      const {result} = run();
      assert.equal(result, step === got.step ? got.result : pass, c.id + ' alone: ' + step);
      if (step === got.step) break;
    }
  }
  return {build, find};
}
