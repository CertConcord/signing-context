import assert from 'node:assert/strict';
import {isSendingTime, expiryOf, readLifetime, requestMismatch, runFlow} from './authorization.mjs';
import {isObject} from './serviceinfo.mjs';
import {httpStatus} from './signresult.mjs';

// The client renews the SAD of a credentials/authorize authorization with credentials/extendTransaction (CSC API 2.2.0 section
// 11.11), which must happen before the SAD expires. An access token is not renewed this way: the SAD of that request comes from
// credentials/authorize or from an earlier renewal. authorization is what the client holds, the SAD and its expiresAt; signRequest
// is the signing request that the authorization is for; request is the renewal request. Before the client sends it:
//   1. form         all three are objects.
//   2. credentialID and hash  those of the signing request, as in checkAuthorizationUse. CSC requires hashes only for SCAL "2"; this
//                   profile always requires exactly one, the same as in the signing request, because section 4 of the draft
//                   admits only an authorization that is bound to one digest. So a hash that is computed after the authorization
//                   (CSC Note 42) is refused.
//   3. SAD          the one that the client holds, a nonempty string, else renewal-sad-mismatch.
//   4. time         now is available and earlier than expiresAt.
// hashAlgorithmOID and clientData are not read. The request is checked again with its reply, at sentAt, the time when it was sent.
// Then the reply is read as in readAuthorization, but only status 200 is read, because CSC has no other success here. The new
// lifetime counts from sentAt. A new SAD that is the same as the old one is accepted: CSC does not say that it differs.
// The result does not show that the service counts the renewal under the same authorization. No result carries a SAD. The request of the authorization is
// not given here: a caller checks with checkAuthorizationUse that it can be used for signRequest before it renews.
export function checkRenewalRequest(authorization, signRequest, request, now) {
  if (!isObject(authorization) || !isObject(signRequest) || !isObject(request)) return {result: 'request-malformed'};
  const mismatch = requestMismatch(request, signRequest);
  if (mismatch) return {result: mismatch};
  const {SAD} = request;
  if (typeof SAD !== 'string' || SAD.length === 0 || SAD !== authorization.SAD) return {result: 'renewal-sad-mismatch'};
  const time = expiryOf(now, authorization.expiresAt);
  return {result: time === 'usable' ? 'requestable' : time};
}

export function readRenewal(authorization, signRequest, renewal, reply) {
  if (!isObject(renewal)) return {result: 'request-malformed'};
  const {request, sentAt} = renewal, sent = checkRenewalRequest(authorization, signRequest, request, sentAt);
  if (sent.result !== 'requestable') return sent;
  if (reply === null) return {result: 'response-lost'};
  if (typeof reply !== 'object' || !httpStatus(reply.status)) return {result: 'response-status-invalid'};
  if (reply.status !== 200) return {result: 'response-refused', status: reply.status};
  const {body} = reply;
  if (!isObject(body) || typeof body.SAD !== 'string' || body.SAD.length === 0) return {result: 'authorization-malformed'};
  const expiresAt = readLifetime(sentAt, body, 'expiresIn');
  return expiresAt === null ? {result: 'authorization-malformed'} : {result: 'authorized', expiresAt};
}

// The result of all exchanges of one authorization in their order: credentials/authorize, any credentials/authorizeCheck, then
// any renewals. Without a renewal it is that of runFlow. The exchange before the first renewal must have given the SAD, else its result
// is the result here. now is the time of the submission: an exchange that was sent after it gives time-unavailable before any reply is
// read, and so does a renewal that was sent before the exchange before it, because a sending time that is too late would make an expired SAD
// look valid. Each renewal is checked against the SAD and the expiry that the client held when it was sent. After a lost or
// refused reply the client does not know whether the SAD that it holds is still valid, because CSC does not say so. It still
// holds that SAD with its expiry, and the service decides: a further renewal or the submission can use it. Any other result ends the
// check. granted is the index of the exchange whose reply has the SAD that the client holds at the end.
export const renewalMethod = 'credentials/extendTransaction';
export function runAuthorization(exchanges, signRequest, now) {
  if (!isSendingTime(now)) return {result: 'time-unavailable'};
  const first = exchanges.findIndex(x => x.method === renewalMethod), end = first < 0 ? exchanges.length : first;
  if (exchanges.some(x => isSendingTime(x.sentAt) && x.sentAt > now)) return {result: 'time-unavailable'};
  const last = runFlow(exchanges.slice(0, end));
  if (last.result !== 'authorized') return last;
  let {expiresAt} = last, granted = end - 1;
  for (const [i, {request, sentAt, reply}] of exchanges.slice(end).entries()) {
    if (!isSendingTime(sentAt) || !(exchanges[end + i - 1].sentAt <= sentAt)) return {result: 'time-unavailable'};
    const got = readRenewal({SAD: exchanges[granted].reply.body.SAD, expiresAt}, signRequest, {request, sentAt}, reply);
    if (got.result === 'authorized') [expiresAt, granted] = [got.expiresAt, end + i];
    else if (got.result !== 'response-lost' && got.result !== 'response-refused') return got;
  }
  return {result: 'authorized', expiresAt, granted};
}

// Replays the request and reply cases of renewal-cases.json. Every other member of the request, and the body of a reply whose status
// is not 200, throws when it is read; the record cases are replayed by submission.mjs.
export function replayRenewalCases(doc) {
  const ids = new Set(), other = (o, ...names) => {
    for (const k of isObject(o) ? Object.keys(o) : []) if (!names.includes(k)) Object.defineProperty(o, k, {enumerable: true, get() {throw new Error('value read');}});
  };
  const base = c => ({authorization: doc.authorization, signRequest: doc.signRequest, request: doc.request, now: doc.sentAt, ...c});
  const run = x => x.check === 'request' ? checkRenewalRequest(x.authorization, x.signRequest, x.request, x.now)
    : readRenewal(x.authorization, x.signRequest, {request: x.request, sentAt: x.now}, x.reply);
  for (const c of doc.exchangeCases) {
    assert(!ids.has(c.id) && ['request', 'reply'].includes(c.check), c.id);
    ids.add(c.id);
    const x = structuredClone(base(c));
    other(x.authorization, 'SAD', 'expiresAt');
    other(x.signRequest, 'credentialID', 'hashes');
    other(x.request, 'credentialID', 'hashes', 'SAD');
    other(x.reply?.body, 'SAD', 'expiresIn');
    other(x.reply, 'status', ...(x.reply?.status === 200 ? ['body'] : []));
    const got = run(x);
    assert.deepEqual(got, c.expect, c.id);
    assert(!JSON.stringify(got).includes('placeholder'), c.id + ' returns a secret');
    // The request rules give the same result before the request is sent and with its reply.
    if (c.check === 'request' && got.result !== 'requestable') assert.deepEqual(run({...x, check: 'reply', reply: null}), got, c.id + ' with a reply');
  }
  // Values that JSON cannot write.
  const b = base({}), ok = {status: 200, body: {SAD: 'placeholder-sad-2'}};
  for (const name of ['authorization', 'signRequest', 'request']) assert.equal(run({...b, check: 'request', [name]: undefined}).result, 'request-malformed', 'not JSON: ' + name);
  assert.equal(readRenewal(b.authorization, b.signRequest, undefined, ok).result, 'request-malformed', 'not JSON: renewal');
  assert.equal(run({...b, reply: undefined}).result, 'response-status-invalid', 'not JSON: reply');
  for (const now of [NaN, Infinity, BigInt(doc.sentAt)]) assert.equal(run({...b, now, reply: ok}).result, 'time-unavailable', 'not JSON: sentAt');
  assert.equal(run({...b, check: 'request', request: {...b.request, SAD: new String(b.request.SAD)}}).result, 'renewal-sad-mismatch', 'not JSON: SAD');
  assert.equal(run({...b, reply: {status: 200, body: {...ok.body, expiresIn: undefined}}}).result, 'authorization-malformed', 'not JSON: expiresIn');
  return doc.exchangeCases.length;
}
