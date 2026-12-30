import assert from 'node:assert/strict';
import {checkServiceInfo, isObject} from './serviceinfo.mjs';
import {httpStatus} from './signresult.mjs';

// The client reads the response to a credentials/authorize or credentials/authorizeCheck request (CSC API 2.2.0 sections
// 11.8 and 11.9). reply is the HTTP status and the parsed JSON body, or null when no response arrived. held is what the
// client knows about its own request: the method, sentAt, the time when it sent the request, and for
// credentials/authorizeCheck pendingSentAt, the time when it sent the latest request of this authorization that was
// answered with 202. Times are whole seconds of the trusted clock that the validity check uses; no time is read from a
// response. The checks run in this order:
//   1. held         an object with one of the two methods; then the times, and pendingSentAt is not later than sentAt.
//   2. no response  null gives response-lost.
//   3. status       an integer from 100 to 599. Every status other than 200 and 202 is refused with its value and its
//                   body is not read.
//   4. body of 202  an object with a REQUIRED handle, a nonempty string. The authorization is pending, and a SAD in the
//                   body is not used. The result gives pendingSentAt for the next request. The client polls with the latest
//                   handle; CSC does not say that it stays the same, so it is not compared.
//   5. body of 200  an object with a REQUIRED SAD, a nonempty string, and an OPTIONAL expiresIn, a positive integer of
//                   seconds; absent means 3600. The deadline must be a safe integer.
// CSC does not say when the lifetime of a SAD starts. As a rule of this profile it counts from the earliest time when the
// service can have issued the SAD: the sending of the credentials/authorize request, or, after a 202, the sending of the
// latest request that was answered with 202, because the authorization was not complete then. A lost or refused response
// does not move that time. The client can so treat a SAD as expired too early, but not too late while its clock does not go back.
// Authorized says only that the service returned a value. It does not show what the user agreed to or that the SAD is
// unspent. The SAD is opaque to the client and is not parsed, and no result carries a SAD or a handle.
const defaultLifetime = 3600; // seconds
const time = t => Number.isSafeInteger(t) && t >= 0;
const nonempty = s => typeof s === 'string' && s.length > 0;

// The end of a lifetime that starts at start: the member name of body, or the default when it is absent. null when it is invalid.
export function readLifetime(start, body, name) {
  const seconds = Object.hasOwn(body, name) ? body[name] : defaultLifetime;
  return Number.isSafeInteger(seconds) && seconds > 0 && Number.isSafeInteger(start + seconds) ? start + seconds : null;
}

export function readAuthorization(held, reply) {
  if (!isObject(held) || !['credentials/authorize', 'credentials/authorizeCheck'].includes(held.method)) return {result: 'request-malformed'};
  const start = held.method === 'credentials/authorize' ? held.sentAt : held.pendingSentAt;
  if (!time(held.sentAt) || !time(start) || start > held.sentAt) return {result: 'time-unavailable'};
  if (reply === null) return {result: 'response-lost'};
  if (typeof reply !== 'object' || !httpStatus(reply.status)) return {result: 'response-status-invalid'};
  const status = reply.status;
  if (status !== 200 && status !== 202) return {result: 'response-refused', status};
  const body = reply.body;
  if (!isObject(body)) return {result: 'authorization-malformed'};
  if (status === 202) return nonempty(body.handle) ? {result: 'authorization-pending', pendingSentAt: held.sentAt} : {result: 'authorization-malformed'};
  if (!nonempty(body.SAD)) return {result: 'authorization-malformed'};
  const expiresAt = readLifetime(start, body, 'expiresIn');
  return expiresAt === null ? {result: 'authorization-malformed'} : {result: 'authorized', expiresAt};
}

// Before the client submits a signatures/signHash request it checks that the authorization was obtained for that request.
// authorization holds request, the credentials/authorize request that the client sent, and the expiresAt read above.
//   1. form         the authorization, its request and signRequest are objects.
//   2. credentialID a nonempty string, the same in both requests.
//   3. hash         numSignatures is the integer 1 and each request has exactly one hash, the same string in both. CSC makes hashes
//                   optional for SCAL "1"; this profile requires it, because section 4 of the draft admits only an authorization
//                   that is bound to one digest.
//   4. time         now is available and earlier than expiresAt. At expiresAt the authorization is expired. This leaves
//                   no margin for the time that the request takes to reach the service.
// Usable does not replace the check of the service, which decides whether the SAD is valid, unspent and unexpired. Not read:
// the other members of the authorization request, among them hashAlgorithmOID, authData and clientData, and the SAD that
// the signing request carries. Whether the hash is the external mu of the document is checked by checkSignRequest before
// this check and again with the result. oauthanswer.mjs checks
// an access token, challenge.mjs the credentials/getChallenge request and its reply, and renewal.mjs credentials/extendTransaction.
// Before it sends a credentials/authorize request the client checks that request, because a wrong one is otherwise found only
// after the user has given the authentication data and the service has issued the SAD. response is the credentials/info body,
// signRequest the signing request that passed checkSignRequest, authorizationRequest the request to be sent.
//   1. form         all three are objects.
//   2. mode         auth/mode is REQUIRED: "explicit" or "oauth2code", else auth-mode-invalid; so a response without auth is
//                   refused here and not by the certificate selection. For "oauth2code" CSC forbids this method, and
//                   oauthrequest.mjs checks the request: authorization-method-unsupported.
//   3. use          the credentialID, numSignatures and hash rules of checkAuthorizationUse, with the same results.
//   4. objects      auth/objects, when present, is an array of objects, each with an id, a nonempty string that occurs once.
//   5. expression   auth/expression, when present, is a string. A nonempty one is not evaluated: CSC lists its operators
//                   but gives no precedence. An absent one is read as empty, which means that every object is needed.
//   6. authData     when present, an array of objects, each with an id, a nonempty string that occurs once and in
//                   auth/objects; ids are compared exactly. Then, without a nonempty expression, every id of auth/objects
//                   is there, or the result is authorization-data-missing.
// The authentication values, such as a PIN or an OTP, are never read, copied or returned, so an absent value is not found.
// Requestable does not say that the authentication data is right, what the user agreed to or that the service issues a SAD.
// Not read: hashAlgorithmOID, which CSC marks Conditional here without a condition and without a value for an external mu,
// the type of an authentication object, description and clientData.
const oneHash = h => Array.isArray(h) && h.length === 1 && nonempty(h[0]);

// The first rule on the credentialID and the one hash that the two requests break, or null.
export function requestMismatch(request, signRequest) {
  if (!nonempty(signRequest.credentialID) || request.credentialID !== signRequest.credentialID) return 'authorization-credential-mismatch';
  if (!oneHash(request.hashes) || !oneHash(signRequest.hashes) || request.hashes[0] !== signRequest.hashes[0]) return 'authorization-hash-mismatch';
  return null;
}
const useMismatch = (request, signRequest) => requestMismatch(request, signRequest) ?? (request.numSignatures === 1 ? null : 'authorization-hash-mismatch');
// The ids of an array of authentication objects, or null when it is malformed. An absent member is an empty list.
export function objectIds(o, name) {
  if (!Object.hasOwn(o, name)) return new Set();
  if (!Array.isArray(o[name])) return null;
  const ids = new Set();
  for (const x of o[name]) {
    if (!isObject(x) || !nonempty(x.id) || ids.has(x.id)) return null;
    ids.add(x.id);
  }
  return ids;
}

export function checkAuthorizationRequest(response, signRequest, authorizationRequest) {
  if (!isObject(response) || !isObject(signRequest) || !isObject(authorizationRequest)) return {result: 'request-malformed'};
  const auth = response.auth;
  if (!isObject(auth) || !['explicit', 'oauth2code'].includes(auth.mode)) return {result: 'auth-mode-invalid'};
  if (auth.mode === 'oauth2code') return {result: 'authorization-method-unsupported'};
  const mismatch = useMismatch(authorizationRequest, signRequest);
  if (mismatch) return {result: mismatch};
  const listed = objectIds(auth, 'objects');
  if (!listed) return {result: 'auth-objects-malformed'};
  const expression = Object.hasOwn(auth, 'expression') ? auth.expression : '';
  if (typeof expression !== 'string') return {result: 'auth-expression-invalid'};
  const sent = objectIds(authorizationRequest, 'authData');
  if (!sent || [...sent].some(id => !listed.has(id))) return {result: 'authorization-data-invalid'};
  if (expression === '' && [...listed].some(id => !sent.has(id))) return {result: 'authorization-data-missing'};
  return {result: 'requestable'};
}

// The last rule before submission, as a result name.
export function expiryOf(now, expiresAt) {
  if (!time(now) || !time(expiresAt)) return 'time-unavailable';
  return now >= expiresAt ? 'authorization-expired' : 'usable';
}

export function checkAuthorizationUse(authorization, signRequest, now) {
  if (!isObject(authorization) || !isObject(authorization.request) || !isObject(signRequest)) return {result: 'request-malformed'};
  const {request, expiresAt} = authorization;
  const mismatch = useMismatch(request, signRequest);
  return {result: mismatch ?? expiryOf(now, expiresAt)};
}

const results = ['authorized', 'authorization-pending', 'authorization-malformed', 'response-lost', 'response-status-invalid', 'response-refused',
  'request-malformed', 'time-unavailable', 'usable', 'authorization-credential-mismatch', 'authorization-hash-mismatch', 'authorization-expired'];

// The result of the last exchange of one authorization. A 202 before it moves the start of the lifetime.
export const isSendingTime = t => Number.isSafeInteger(t) && t >= 0;
export function runFlow(exchanges) {
  // Every sending time is checked before the first comparison, so that a later exchange cannot hide one that is no time.
  if (!exchanges.every(x => isSendingTime(x.sentAt))) return {result: 'time-unavailable'};
  let pendingSentAt, last;
  for (const {method, sentAt, reply} of exchanges) {
    last = readAuthorization({method, sentAt, pendingSentAt}, reply);
    if (last.result === 'authorization-pending') pendingSentAt = last.pendingSentAt;
  }
  return last;
}

const checks = {
  read: c => readAuthorization(c.held, c.reply),
  flow: c => runFlow(c.exchanges),
  use: c => checkAuthorizationUse(c.authorization, c.signRequest, c.now),
  'service-info': c => checkServiceInfo(c.info, c.signRequest)
};

export function replayAuthorizationCases(doc) {
  const ids = new Set();
  for (const c of doc.cases) {
    assert(!ids.has(c.id) && c.actor === 'client' && Object.hasOwn(checks, c.check), c.id);
    ids.add(c.id);
    assert.deepEqual(checks[c.check](c), c.expect, c.id);
  }
  // Values that JSON cannot write.
  const read = doc.cases.find(c => c.id === 'authorize-sad'), use = doc.cases.find(c => c.id === 'use'), info = doc.cases.find(c => c.check === 'service-info');
  assert.equal(readAuthorization(undefined, read.reply).result, 'request-malformed', 'not JSON: held');
  assert.equal(readAuthorization(read.held).result, 'response-status-invalid', 'not JSON: reply');
  for (const sentAt of [NaN, Infinity, 1800000000n]) assert.equal(readAuthorization({...read.held, sentAt}, read.reply).result, 'time-unavailable', 'not JSON: sentAt');
  for (const status of [NaN, Infinity, 200n, new Number(200)]) assert.equal(readAuthorization(read.held, {...read.reply, status}).result, 'response-status-invalid', 'not JSON: status');
  for (const expiresIn of [NaN, Infinity, 300n, undefined]) assert.equal(readAuthorization(read.held, {status: 200, body: {...read.reply.body, expiresIn}}).result, 'authorization-malformed', 'not JSON: expiresIn');
  assert.equal(checkAuthorizationUse(undefined, use.signRequest, use.now).result, 'request-malformed', 'not JSON: authorization');
  assert.equal(checkAuthorizationUse(use.authorization, undefined, use.now).result, 'request-malformed', 'not JSON: signRequest');
  for (const now of [NaN, Infinity, -Infinity]) assert.equal(checkAuthorizationUse(use.authorization, use.signRequest, now).result, 'time-unavailable', 'not JSON: now');
  assert.equal(checkServiceInfo(info.info, undefined).result, 'request-malformed', 'not JSON: service information request');
  for (const r of results) assert(doc.cases.some(c => c.expect.result === r), r);
  return doc.cases.length;
}

// Replays authorization-request-cases.json. resultDoc gives the credentials/info body. An authentication value that the check
// reads throws, and the whole result is compared, so it holds nothing else.
export function replayAuthorizationRequestCases(doc, resultDoc) {
  const body = resultDoc.cases.find(c => c.id === doc.base).held.response, ids = new Set();
  const input = (c, name, value) => Object.hasOwn(c, name) ? c[name] : value;
  const sealed = request => {
    const r = structuredClone(request);
    for (const o of Array.isArray(r?.authData) ? r.authData : []) {
      if (isObject(o) && Object.hasOwn(o, 'value')) Object.defineProperty(o, 'value', {enumerable: true, get() {throw new Error('authentication value read');}});
    }
    return r;
  };
  assert(!Object.hasOwn(body, 'auth'), 'the body has no auth of its own');
  for (const c of doc.cases) {
    assert(!ids.has(c.id), c.id);
    ids.add(c.id);
    const response = input(c, 'response', {...body, ...(Object.hasOwn(c, 'auth') && {auth: c.auth})});
    assert.deepEqual(checkAuthorizationRequest(response, c.signRequest, sealed(c.authorizationRequest)), {result: c.expect}, c.id);
    // The check before submission gives the same result for the same two requests.
    const use = {requestable: 'usable', 'authorization-credential-mismatch': c.expect, 'authorization-hash-mismatch': c.expect}[c.expect];
    if (use) assert.equal(checkAuthorizationUse({request: sealed(c.authorizationRequest), expiresAt: 1}, c.signRequest, 0).result, use, c.id + ' in use');
  }
  // Values that JSON cannot write.
  const {signRequest, authorizationRequest} = doc.cases[0], auth = {mode: 'explicit'}, check = (a, more) => checkAuthorizationRequest({auth: a}, signRequest, {...authorizationRequest, authData: [], ...more}).result;
  assert.equal(check(auth), 'requestable', 'not JSON: base');
  assert.equal(checkAuthorizationRequest(undefined, signRequest, authorizationRequest).result, 'request-malformed', 'not JSON: response');
  assert.equal(checkAuthorizationRequest({auth}, undefined, authorizationRequest).result, 'request-malformed', 'not JSON: signRequest');
  assert.equal(checkAuthorizationRequest({auth}, signRequest, undefined).result, 'request-malformed', 'not JSON: authorizationRequest');
  for (const objects of [undefined, new Array(1)]) assert.equal(check({...auth, objects}), 'auth-objects-malformed', 'not JSON: objects');
  assert.equal(check({...auth, expression: undefined}), 'auth-expression-invalid', 'not JSON: expression');
  for (const authData of [undefined, new Array(1)]) assert.equal(check(auth, {authData}), 'authorization-data-invalid', 'not JSON: authData');
  for (const [rule, n] of [['accepted', 10], ['not-checked', 12], ['mode', 15], ['credential', 7], ['hash', 14], ['objects', 12], ['expression', 5], ['data', 18], ['missing', 6], ['form', 9], ['order', 8]]) assert.equal(doc.cases.filter(c => c.rule === rule).length, n, rule);
  return doc.cases.length;
}
