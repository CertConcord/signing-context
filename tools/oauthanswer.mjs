import assert from 'node:assert/strict';
import {expiryOf, readLifetime} from './authorization.mjs';
import {issuerFault, serverFault} from './issuer.mjs';
import {credentialEntry, entryHash, pairsOf, readOAuthRequest, readSentRequest, requestMismatch, unread} from './oauthrequest.mjs';
import {isObject} from './serviceinfo.mjs';
import {httpStatus} from './signresult.mjs';

// The client reads what comes back for the oauth2/authorize request that it sent (CSC API 2.2.0 sections 8.2.2 and 8.2.4).
// parameters is that request as name and value pairs, as in oauthrequest.mjs. It must be an array of such pairs and keep the rules
// 3, 4 and the first part of 6 of the check there, with the same results, in each of the three functions.
//
// readAuthorizationAnswer reads the decoded query of the redirect as name and value pairs, or null when none arrived. server is the
// authorization server of the request, as in issuer.mjs, or undefined; one that is not valid gives authorization-server-invalid first.
//   1. no answer  null gives response-lost.
//   2. form       pairs with string names. A name that RFC 6749 defines for this answer does not occur twice (section 3.1, as
//                 corrected by erratum 5708); else authorization-answer-invalid. With server the same holds for iss, a rule of this profile.
//   3. state      the string that the request had, or absent when the request had none; else authorization-state-mismatch. It is
//                 compared before an error is read, because an answer to another request says nothing about this one.
//   4. iss        with server only: the issuer of the server, or absent when the server is not known to send it; else
//                 authorization-issuer-mismatch, also for an error, because it does not come from the expected server then.
//   5. result     exactly one of code and error, a nonempty string in the characters of RFC 6749 appendix A. An error gives authorization-refused without its value.
// An unknown name is ignored, also when it occurs twice, as RFC 6749 section 4.1.2 requires.
// Without state the answer is not tied to the request here, and without server not to the authorization server.
const answerNames = ['state', 'code', 'error'], definedNames = [...answerNames, 'error_description', 'error_uri'];
const nonempty = s => typeof s === 'string' && s.length > 0;
// RFC 6749 appendix A: code is one or more VSCHAR (A.11), error one or more NQSCHAR (A.7), which leaves out the quotation mark and the backslash.
const grammar = {code: /^[\x20-\x7e]+$/, error: /^[\x20\x21\x23-\x5b\x5d-\x7e]+$/};

export function readAuthorizationAnswer(parameters, answer, server) {
  if (!pairsOf(parameters, unread)) return {result: 'request-malformed'};
  const request = readSentRequest(parameters);
  if (request.fault) return {result: request.fault};
  const invalid = serverFault(server);
  if (invalid) return {result: invalid};
  if (answer === null) return {result: 'response-lost'};
  if (!Array.isArray(answer) || !answer.every(p => Array.isArray(p) && p.length === 2 && typeof p[0] === 'string')) return {result: 'authorization-answer-invalid'};
  const names = answer.map(p => p[0]), has = n => names.includes(n), value = n => answer.find(p => p[0] === n)?.[1];
  if ((server === undefined ? definedNames : [...definedNames, 'iss']).some(n => names.filter(x => x === n).length > 1)) return {result: 'authorization-answer-invalid'};
  if (has('state') !== (request.state !== undefined) || value('state') !== request.state) return {result: 'authorization-state-mismatch'};
  const foreign = issuerFault(server, names.filter(n => n === 'iss').length, server && value('iss'));
  if (foreign) return {result: foreign};
  const kind = has('code') ? 'code' : 'error';
  if (has('code') === has('error') || !nonempty(value(kind)) || !grammar[kind].test(value(kind))) return {result: 'authorization-answer-invalid'};
  return {result: has('code') ? 'code-received' : 'authorization-refused'};
}

// readTokenReply reads the oauth2/token reply for the code: the HTTP status and the parsed JSON body, or null. held gives the
// parameters and sentAt, the time when the client sent the token request, in whole seconds of the trusted clock.
//   1. held         an object; then the request, then the time.
//   2. status       as in readAuthorization, but every status other than 200 is refused with its value and its body is not read.
//   3. body         an object. access_token is a nonempty string, expires_in follows the rules of expiresIn there, and refresh_token,
//                   which CSC allows only for the scope "service", is absent; else authorization-malformed.
//   4. token_type   "Bearer" in any case (RFC 6749 section 5.1). Section 7.1 forbids the use of a token of a type that the client does
//                   not understand: token-type-unsupported.
//   5. scope        when present, "credential".
//   6. credential   credentialID, when present, is the one of the request.
//   7. details      authorization_details, REQUIRED when the request had it (RFC 9396 section 7), and read whenever present, because the
//                   user can have granted something else than the request asked for. It is an array with one entry of a credential
//                   type that keeps the rules on a request, else authorization-details-invalid. RFC 9396 lets the server omit values;
//                   this profile requires the credentialID and the one digest of the request there. numSignatures can be
//                   absent and is otherwise the integer 1.
// Authorized does not say that the token is bound to the hash. Without authorization_details nothing in the reply shows it.
export function readTokenReply(held, reply) {
  if (!isObject(held) || !pairsOf(held.parameters, unread)) return {result: 'request-malformed'};
  const request = readSentRequest(held.parameters);
  if (request.fault) return {result: request.fault};
  if (!Number.isSafeInteger(held.sentAt) || held.sentAt < 0) return {result: 'time-unavailable'};
  if (reply === null) return {result: 'response-lost'};
  if (typeof reply !== 'object' || !httpStatus(reply.status)) return {result: 'response-status-invalid'};
  if (reply.status !== 200) return {result: 'response-refused', status: reply.status};
  const body = reply.body, has = n => Object.hasOwn(body, n);
  if (!isObject(body) || !nonempty(body.access_token) || has('refresh_token')) return {result: 'authorization-malformed'};
  const expiresAt = readLifetime(held.sentAt, body, 'expires_in');
  if (expiresAt === null) return {result: 'authorization-malformed'};
  if (typeof body.token_type !== 'string' || !/^bearer$/i.test(body.token_type)) return {result: 'token-type-unsupported'};
  if (has('scope') && body.scope !== 'credential') return {result: 'authorization-scope-invalid'};
  if (has('credentialID') && body.credentialID !== request.credentialID) return {result: 'authorization-credential-mismatch'};
  const mismatch = request.useDetails || has('authorization_details') ? approvalMismatch(body.authorization_details, request) : null;
  return mismatch ? {result: mismatch} : {result: 'authorized', expiresAt};
}
// The first rule of step 7 that a parsed authorization_details value breaks, or null.
export function approvalMismatch(list, request) {
  const entry = credentialEntry(list);
  if (!entry || Object.hasOwn(entry, 'signatureQualifier') && typeof entry.signatureQualifier !== 'string') return 'authorization-details-invalid';
  if (!nonempty(entry.credentialID) || entry.credentialID !== request.credentialID) return 'authorization-credential-mismatch';
  if (Object.hasOwn(entry, 'numSignatures') && entry.numSignatures !== 1) return 'authorization-hash-mismatch';
  return request.hash && entryHash(entry)?.equals(request.hash) ? null : 'authorization-hash-mismatch';
}

// checkTokenUse is checkAuthorizationUse for a token: authorization holds the parameters of the request and the expiresAt read above.
//   1. form     the authorization and signRequest are objects; then the request.
//   2. use      credentialID, count and hash of the request against the signing request, as in the check before the user was sent.
//   3. time     as in checkAuthorizationUse.
// Usable does not replace the check of the service.
// The secrets: of code and access_token the functions read only whether each is a nonempty string, and state is only compared. The
// value of refresh_token, of error_description, error_uri and every unknown member, and of the names that oauthrequest.mjs does not
// read, is never read. No result carries any of them, and no token is parsed. tokenrequest.mjs checks the token request. After a
// pushed request, parameters are those that pushed.mjs gives. The value
// of iss is only compared, and only with server. Not covered: refresh tokens.
export function checkTokenUse(authorization, signRequest, now) {
  if (!isObject(authorization) || !pairsOf(authorization.parameters, unread) || !isObject(signRequest)) return {result: 'request-malformed'};
  const request = readOAuthRequest(authorization.parameters);
  const fault = request.fault ?? requestMismatch(request, signRequest);
  return {result: fault ?? expiryOf(now, authorization.expiresAt)};
}

const checks = {
  answer: c => readAuthorizationAnswer(sealPairs(c.parameters, n => unread.includes(n)), sealPairs(c.answer, n => !answerNames.includes(n))),
  reply: c => readTokenReply(sealHeld(c.held, 'sentAt'), sealReply(c.reply)),
  use: c => checkTokenUse(sealHeld(c.authorization, 'expiresAt'), c.signRequest, c.now)
};
const bodyNames = ['access_token', 'token_type', 'expires_in', 'scope', 'credentialID', 'authorization_details'];
// A value that a function must not read throws.
const trap = (o, k) => Object.defineProperty(o, k, {enumerable: true, get() {throw new Error('secret read');}});
function sealPairs(parameters, closed) {
  const list = structuredClone(parameters);
  for (const p of Array.isArray(list) ? list : []) if (Array.isArray(p) && closed(p[0])) trap(p, 1);
  return list;
}
function sealMembers(o, names) {
  for (const k of isObject(o) ? Object.keys(o) : []) if (!names.includes(k)) trap(o, k);
  return o;
}
function sealHeld(held, time) {
  const o = sealMembers(structuredClone(held), ['parameters', time]);
  if (isObject(o)) o.parameters = sealPairs(o.parameters, n => unread.includes(n));
  return o;
}
function sealReply(reply) {
  const o = structuredClone(reply);
  if (isObject(o) && o.status !== 200) return sealMembers(o, ['status']);
  if (isObject(o)) sealMembers(o.body, bodyNames);
  return o;
}

// Replays oauth-answer-name-cases.json, which has the form of oauth-answer-cases.json.
export function replayOAuthAnswerNameCases(doc) {
  replayAll(doc);
  for (const [rule, n] of [['ignored', 13], ['repeated', 24], ['order', 4]]) assert.equal(doc.cases.filter(c => c.rule === rule).length, n, rule);
  return doc.cases.length;
}

// The whole result is compared, so it holds nothing else.
function replayAll(doc) {
  const ids = new Set();
  for (const c of doc.cases) {
    assert(!ids.has(c.id) && Object.hasOwn(checks, c.check), c.id);
    ids.add(c.id);
    const result = checks[c.check](c);
    assert(!JSON.stringify(result).includes('placeholder'), c.id + ' returns a secret');
    assert.deepEqual(result, c.expect, c.id);
  }
}

// Replays oauth-answer-cases.json.
export function replayOAuthAnswerCases(doc) {
  replayAll(doc);
  // Values that JSON cannot write.
  const at = id => doc.cases.find(c => c.id === id);
  const {parameters, answer} = at('answer-code'), {held, reply} = at('reply'), {authorization, signRequest, now} = at('use');
  assert.equal(readAuthorizationAnswer(undefined, answer).result, 'request-malformed', 'not JSON: parameters');
  assert.equal(readAuthorizationAnswer(parameters).result, 'authorization-answer-invalid', 'not JSON: answer');
  assert.equal(readAuthorizationAnswer(parameters, [...answer, ['state', undefined]]).result, 'authorization-state-mismatch', 'not JSON: state');
  assert.equal(readAuthorizationAnswer(parameters, [['code', undefined]]).result, 'authorization-answer-invalid', 'not JSON: code');
  assert.equal(readTokenReply(undefined, reply).result, 'request-malformed', 'not JSON: held');
  assert.equal(readTokenReply(held).result, 'response-status-invalid', 'not JSON: reply');
  for (const sentAt of [NaN, Infinity, 1800000000n]) assert.equal(readTokenReply({...held, sentAt}, reply).result, 'time-unavailable', 'not JSON: sentAt');
  for (const status of [NaN, 200n, new Number(200)]) assert.equal(readTokenReply(held, {...reply, status}).result, 'response-status-invalid', 'not JSON: status');
  for (const [name, expect] of [['expires_in', 'authorization-malformed'], ['refresh_token', 'authorization-malformed'], ['scope', 'authorization-scope-invalid'], ['credentialID', 'authorization-credential-mismatch'], ['authorization_details', 'authorization-details-invalid']]) {
    assert.equal(readTokenReply(held, {status: 200, body: {...reply.body, [name]: undefined}}).result, expect, 'not JSON: ' + name);
  }
  assert.equal(checkTokenUse(undefined, signRequest, now).result, 'request-malformed', 'not JSON: authorization');
  assert.equal(checkTokenUse(authorization, undefined, now).result, 'request-malformed', 'not JSON: signRequest');
  for (const t of [NaN, Infinity, -Infinity]) assert.equal(checkTokenUse(authorization, signRequest, t).result, 'time-unavailable', 'not JSON: now');
  for (const [rule, n] of [['answer', 12], ['answer-state', 9], ['answer-form', 16], ['answer-request', 7], ['answer-order', 4], ['reply', 20], ['reply-status', 14], ['reply-body', 18], ['reply-type', 7], ['reply-scope', 5], ['reply-credential', 11], ['reply-hash', 17], ['reply-details', 14], ['reply-request', 10], ['reply-order', 8], ['use', 30], ['use-request', 7], ['use-order', 3]]) assert.equal(doc.cases.filter(c => c.rule === rule).length, n, rule);
  return doc.cases.length;
}
