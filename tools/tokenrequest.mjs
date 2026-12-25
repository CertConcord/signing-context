import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {approvalMismatch, readAuthorizationAnswer} from './oauthanswer.mjs';
import {parsedDetails, readOAuthRequest, unread} from './oauthrequest.mjs';

// The client checks its oauth2/token request (CSC API 2.2.0 section 8.2.4, grant type "authorization_code") before it sends it,
// because an authorization code can be used only once (RFC 6749 section 4.1.2), so a wrong request can cost the user a new authorization.
// parameters is the oauth2/authorize request, answer the decoded query of the redirect and tokenRequest the decoded form body, all
// as name and value pairs in their order. The checks run in this order:
//   1. answer         readAuthorizationAnswer, with the same server, gives code-received; any other result is returned as it is.
//   2. form           tokenRequest is an array of pairs with string names, and the values that are read are strings.
//   3. parameters     no name occurs twice, grant_type is "authorization_code" and client_id is the one of the first request.
//                     refresh_token, scope, code_challenge and code_challenge_method are absent. CSC forbids the first for this
//                     grant type; that the others belong only to the first request is a rule of this profile.
//   4. code           the string of the answer, else token-code-mismatch.
//   5. redirect_uri   the same string as in the first request, or absent from both, else token-redirect-mismatch.
//   6. code_verifier  43 to 128 unreserved characters (RFC 7636 section 4.1), else code-verifier-invalid; the base64url of its SHA-256
//                     is the code_challenge of the first request, else code-verifier-mismatch.
//   7. details        authorization_details is there exactly when the first request had it. Its text follows the rules on a request
//                     and its entry those on the entry of a token reply, with the same results.
// code is only compared, and code_verifier only matched against its form and hashed once. Neither they nor the hash are kept, returned or
// put into an error. The values of client_secret, client_assertion, client_assertion_type and every unknown name are not read.
// Requestable does not say that the code is unused or unexpired, that the verifier is random or new, or that the server accepts the
// request. Not covered: the client authentication, and the grant types "client_credentials" and "refresh_token".
const read = ['grant_type', 'client_id', 'code', 'redirect_uri', 'code_verifier', 'authorization_details'];
const foreign = ['refresh_token', 'scope', 'code_challenge', 'code_challenge_method'];

export function checkTokenRequest(parameters, answer, tokenRequest, server) {
  const answered = readAuthorizationAnswer(parameters, answer, server);
  if (answered.result !== 'code-received') return answered;
  if (!Array.isArray(tokenRequest) || !tokenRequest.every(p => Array.isArray(p) && p.length === 2 && typeof p[0] === 'string' && (!read.includes(p[0]) || typeof p[1] === 'string'))) return {result: 'request-malformed'};
  const names = tokenRequest.map(p => p[0]), of = (list, n) => list.find(p => p[0] === n)?.[1], value = n => of(tokenRequest, n);
  if (new Set(names).size !== names.length || foreign.some(n => names.includes(n))) return {result: 'token-request-invalid'};
  if (value('grant_type') !== 'authorization_code' || value('client_id') !== of(parameters, 'client_id')) return {result: 'token-request-invalid'};
  if (value('code') !== of(answer, 'code')) return {result: 'token-code-mismatch'};
  if (value('redirect_uri') !== of(parameters, 'redirect_uri')) return {result: 'token-redirect-mismatch'};
  const verifier = value('code_verifier');
  if (verifier === undefined || !/^[A-Za-z0-9._~-]{43,128}$/.test(verifier)) return {result: 'code-verifier-invalid'};
  if (createHash('sha256').update(verifier).digest('base64url') !== of(parameters, 'code_challenge')) return {result: 'code-verifier-mismatch'};
  const request = readOAuthRequest(parameters);
  if (names.includes('authorization_details') !== request.useDetails) return {result: 'authorization-details-invalid'};
  const mismatch = request.useDetails ? approvalMismatch(parsedDetails(value('authorization_details')), request) : null;
  return {result: mismatch ?? 'requestable'};
}

// Replays the exchanges of answer-issuer-cases.json: the answer, and the token request that would follow it. The value of iss throws
// without a server, and every value of the answer throws when the server is not valid.
export function replayAnswerIssuerCases(doc) {
  const ids = new Set(doc.cases.map(c => c.id));
  const trap = (o, k) => Object.defineProperty(o, k, {enumerable: true, get() {throw new Error('secret read');}});
  for (const c of doc.exchanges) {
    assert(!ids.has(c.id), c.id);
    ids.add(c.id);
    const {parameters, answer, tokenRequest, server} = structuredClone({...doc.default, ...c});
    const open = c.expect === 'authorization-server-invalid' ? [] : ['state', 'code', 'error', ...(server === undefined ? [] : ['iss'])];
    for (const p of answer ?? []) if (!open.includes(p[0])) trap(p, 1);
    for (const k of typeof server === 'object' ? Object.keys(server ?? {}) : []) if (!['issuer', 'issSupported'].includes(k)) trap(server, k);
    const read = readAuthorizationAnswer(parameters, answer, server), sent = checkTokenRequest(parameters, answer, tokenRequest, server);
    assert.deepEqual(read, {result: c.expect}, c.id);
    assert.deepEqual(sent, {result: c.expect === 'code-received' ? 'requestable' : c.expect}, c.id + ' token request');
  }
  return doc.exchanges.length;
}

// Replays token-request-cases.json. A value that the check must not read throws. The whole result is compared, and a result that
// holds the text of a placeholder, as every code and verifier does, fails.
export function replayTokenRequestCases(doc) {
  const ids = new Set();
  const sealed = (list, closed) => {
    const copy = structuredClone(list);
    for (const p of Array.isArray(copy) ? copy : []) {
      if (Array.isArray(p) && p.length > 1 && closed(p[0])) Object.defineProperty(p, 1, {enumerable: true, get() {throw new Error('secret read');}});
    }
    return copy;
  };
  for (const c of doc.cases) {
    assert(!ids.has(c.id), c.id);
    ids.add(c.id);
    const result = checkTokenRequest(sealed(c.parameters, n => unread.includes(n)), sealed(c.answer, n => !['state', 'code', 'error'].includes(n)), sealed(c.tokenRequest, n => !read.includes(n)));
    assert(!JSON.stringify(result).includes('placeholder'), c.id + ' returns a secret');
    assert.deepEqual(result, {result: c.expect}, c.id);
  }
  // Values that JSON cannot write.
  const {parameters, answer, tokenRequest} = doc.cases[0], check = (...a) => checkTokenRequest(...a).result;
  assert.equal(check(undefined, answer, tokenRequest), 'request-malformed', 'not JSON: parameters');
  assert.equal(check(parameters, undefined, tokenRequest), 'authorization-answer-invalid', 'not JSON: answer');
  assert.equal(check(parameters, answer, undefined), 'request-malformed', 'not JSON: tokenRequest');
  assert.equal(check(parameters, answer, [...tokenRequest, ...new Array(1)]), 'request-malformed', 'not JSON: pair');
  assert.equal(check(parameters, answer, [...tokenRequest, ['redirect_uri', undefined]]), 'request-malformed', 'not JSON: value');
  for (const [rule, n] of [['accepted', 9], ['not-read', 6], ['answer', 7], ['form', 13], ['parameters', 17], ['code', 6], ['redirect', 8], ['verifier-form', 14], ['verifier-hash', 6], ['details', 19], ['order', 8]]) assert.equal(doc.cases.filter(c => c.rule === rule).length, n, rule);
  return doc.cases.length;
}
