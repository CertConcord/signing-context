import assert from 'node:assert/strict';
import {readLifetime} from './authorization.mjs';
import {checkOAuthAuthorizationRequest, pairsOf, readOAuthRequest, unread} from './oauthrequest.mjs';
import {isObject} from './serviceinfo.mjs';
import {httpStatus} from './signresult.mjs';

// The client can push its oauth2/authorize request to the server (CSC API 2.2.0 section 8.2.3, RFC 9126) and then sends the user with a
// request_uri that stands for it. parameters is the pushed form body and query the decoded query of the oauth2/authorize request, both as
// name and value pairs in their order, as in oauthrequest.mjs.
//
// checkPushedRequest runs before the request is pushed, with the rules, the order and the results of checkOAuthAuthorizationRequest.
// The one difference: client_secret, client_assertion and client_assertion_type can be there, each once, because the client
// authenticates in this request (RFC 9126 section 2.1). request_uri stays refused, as that section requires, and so are code_verifier,
// access_token and refresh_token, a rule of this profile: that section gives them no meaning here.
//
// readPushedReply reads the reply. held has the parameters and sentAt, the time when the client sent the request, in whole seconds
// of the trusted clock.
//   1. held         an object; then the request on its own, then the time.
//   2. status       as in readAuthorization, but only 201 is read; every other one is refused with its value, also 200.
//   3. body         an object with request_uri, a nonempty string, and expires_in, a positive integer that is REQUIRED here (RFC 9126 section
//                   2.2) and follows the other rules of expiresIn; else pushed-reply-malformed.
//
// checkPushedAuthorizationRequest runs before the user is sent with the query at the time authorizeSentAt.
//   1. reply        readPushedReply gives request-pushed; any other result is returned as it is.
//   2. query        pairs as in oauthrequest.mjs; exactly client_id and request_uri, each once, because CSC forbids every other
//                   parameter beside request_uri, with the client_id of the pushed request; else oauth-request-invalid.
//   3. request_uri  the string of the reply, else request-uri-mismatch.
//   4. time         not before sentAt, else time-unavailable, and before the end of the lifetime, else request-uri-expired.
// request_uri is only compared. The values of the client authentication and of the names that oauthrequest.mjs does not read are never read,
// and no result has any of them. Requestable does not say that the request_uri was not used before, which RFC 9126 section 4 forbids the client;
// its form, the client authentication and the audience of a client_assertion are not checked either. Not covered: a pushed Request Object.
export const authentication = ['client_secret', 'client_assertion', 'client_assertion_type'];
export const pushedUnread = [...unread, ...authentication];
const nonempty = s => typeof s === 'string' && s.length > 0;
const named = (list, n) => list.filter(p => p[0] === n);

// The pushed parameters without the client authentication: what the oauth2/authorize request would have.
export const authorizationParameters = parameters => parameters.filter(p => !authentication.includes(p[0]));
const repeatsAuthentication = parameters => authentication.some(n => named(parameters, n).length > 1);

export function checkPushedRequest(response, signRequest, parameters) {
  if (!pairsOf(parameters, pushedUnread)) return {result: 'request-malformed'};
  const got = checkOAuthAuthorizationRequest(response, signRequest, authorizationParameters(parameters));
  if (['request-malformed', 'auth-mode-invalid', 'authorization-method-unsupported'].includes(got.result)) return got;
  return repeatsAuthentication(parameters) ? {result: 'oauth-request-invalid'} : got;
}

export function readPushedReply(held, reply) {
  if (!isObject(held) || !pairsOf(held.parameters, pushedUnread)) return {result: 'request-malformed'};
  if (repeatsAuthentication(held.parameters)) return {result: 'oauth-request-invalid'};
  const request = readOAuthRequest(authorizationParameters(held.parameters));
  if (request.fault) return {result: request.fault};
  if (!Number.isSafeInteger(held.sentAt) || held.sentAt < 0) return {result: 'time-unavailable'};
  if (reply === null) return {result: 'response-lost'};
  if (typeof reply !== 'object' || !httpStatus(reply.status)) return {result: 'response-status-invalid'};
  if (reply.status !== 201) return {result: 'response-refused', status: reply.status};
  const {body} = reply;
  if (!isObject(body) || !nonempty(body.request_uri) || !Object.hasOwn(body, 'expires_in')) return {result: 'pushed-reply-malformed'};
  const expiresAt = readLifetime(held.sentAt, body, 'expires_in');
  return expiresAt === null ? {result: 'pushed-reply-malformed'} : {result: 'request-pushed', expiresAt};
}

export function checkPushedAuthorizationRequest(held, reply, query, authorizeSentAt) {
  const pushed = readPushedReply(held, reply);
  if (pushed.result !== 'request-pushed') return pushed;
  if (!pairsOf(query, unread)) return {result: 'request-malformed'};
  const [client, ...more] = named(query, 'client_id'), [uri] = named(query, 'request_uri');
  if (query.length !== 2 || !client || !uri || more.length > 0 || client[1] !== named(held.parameters, 'client_id')[0][1]) return {result: 'oauth-request-invalid'};
  if (uri[1] !== reply.body.request_uri) return {result: 'request-uri-mismatch'};
  if (!Number.isSafeInteger(authorizeSentAt) || authorizeSentAt < held.sentAt) return {result: 'time-unavailable'};
  return {result: authorizeSentAt < pushed.expiresAt ? 'requestable' : 'request-uri-expired'};
}

// Replays the cases of pushed-request-cases.json that are not records. A value that must not be read throws, the whole result is
// compared, and a result that holds the text of a placeholder fails.
export function replayPushedRequestCases(doc, resultDoc) {
  const body = resultDoc.cases.find(c => c.id === doc.base).held.response, ids = new Set(doc.cases.map(c => c.id));
  const trap = (o, k) => Object.defineProperty(o, k, {enumerable: true, get() {throw new Error('secret read');}});
  const pairs = (list, closed) => {for (const p of Array.isArray(list) ? list : []) if (Array.isArray(p) && closed.includes(p[0])) trap(p, 1);};
  const members = (o, names) => {for (const k of isObject(o) ? Object.keys(o) : []) if (!names.includes(k)) trap(o, k);};
  for (const c of doc.exchanges) {
    assert(!ids.has(c.id), c.id);
    ids.add(c.id);
    const x = structuredClone({...doc.default, ...c});
    pairs(x.parameters, [...unread, 'client_secret', 'client_assertion', 'client_assertion_type']);
    pairs(x.query, unread);
    members(x.reply, x.reply?.status === 201 ? ['status', 'body'] : ['status']);
    if (x.reply?.status === 201) members(x.reply.body, ['request_uri', 'expires_in']);
    const held = {parameters: x.parameters, sentAt: x.sentAt};
    const got = x.check === 'request' ? checkPushedRequest({...body, auth: x.auth}, x.signRequest, x.parameters)
      : x.check === 'reply' ? readPushedReply(held, x.reply) : checkPushedAuthorizationRequest(held, x.reply, x.query, x.authorizeSentAt);
    assert(!JSON.stringify(got).includes('placeholder'), c.id + ' returns a secret');
    assert.deepEqual(got, c.expect, c.id);
  }
  // Values that JSON cannot write.
  const {parameters, sentAt, reply, query, authorizeSentAt, signRequest, auth} = doc.default, held = {parameters, sentAt};
  assert.equal(checkPushedRequest(undefined, signRequest, parameters).result, 'request-malformed', 'not JSON: response');
  assert.equal(checkPushedRequest({auth}, signRequest, undefined).result, 'request-malformed', 'not JSON: parameters');
  assert.equal(readPushedReply(undefined, reply).result, 'request-malformed', 'not JSON: held');
  assert.equal(readPushedReply(held, undefined).result, 'response-status-invalid', 'not JSON: reply');
  assert.equal(readPushedReply(held, {status: 201, body: {request_uri: 'x', expires_in: undefined}}).result, 'pushed-reply-malformed', 'not JSON: expires_in');
  assert.equal(checkPushedAuthorizationRequest(held, reply, undefined, authorizeSentAt).result, 'request-malformed', 'not JSON: query');
  assert.equal(checkPushedAuthorizationRequest(held, reply, query, NaN).result, 'time-unavailable', 'not JSON: authorizeSentAt');
  return doc.exchanges.length;
}
