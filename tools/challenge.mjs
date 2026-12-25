import assert from 'node:assert/strict';
import {objectIds} from './authorization.mjs';
import {isObject} from './serviceinfo.mjs';
import {httpStatus} from './signresult.mjs';

// The client asks for the challenge of an authentication object before the credentials/authorize request (CSC API 2.2.0 section
// 11.10). response is the credentials/info body, signRequest the signing request, challengeRequest the credentials/getChallenge
// request.
//
// checkChallengeRequest runs before the request is sent:
//   1. form         all three are objects.
//   2. mode         auth/mode as in checkAuthorizationRequest, with the same results.
//   3. credential   credentialID is a nonempty string and the one of the signing request.
//   4. objects      auth/objects as there; an id that occurs twice is refused.
//   5. object       authObjectID is the id of one of them, compared exactly, else challenge-object-unknown.
// Other members of the request, of auth and of the objects are not read, among them the type of the object: CSC requires this request
// for "ChallengeResponse" and "ChallengeResponseOOB", and Note 44 also recommends it for a one-time password.
//
// readChallenge repeats that check and reads reply, the HTTP status and the parsed JSON body, or null when no response arrived:
//   1. no reply     response-lost.
//   2. status       an integer from 100 to 599, else response-status-invalid, also for a reply that is not an object.
//   3. 201 and 204  challenge-sent: the challenge was sent out of band. The body is not read. Section 11.10 gives 204 for this and the
//                   description of those two types 201. This profile reads both in the same way.
//   4. 200          challenge-received when the body is an object whose challenge is a nonempty string, else challenge-malformed. Other
//                   members are not read.
//   5. other        response-refused with the status. The body is not read.
// No result holds the challenge: the
// client takes it from the body to display it. Neither result shows that the challenge is fresh, who made it, that it reached the user,
// or that the reply belongs to the request. The text comes from the service and is not trusted.
const nonempty = s => typeof s === 'string' && s.length > 0;

export function checkChallengeRequest(response, signRequest, challengeRequest) {
  if (!isObject(response) || !isObject(signRequest) || !isObject(challengeRequest)) return {result: 'request-malformed'};
  const auth = response.auth, {credentialID, authObjectID} = challengeRequest;
  if (!isObject(auth) || !['explicit', 'oauth2code'].includes(auth.mode)) return {result: 'auth-mode-invalid'};
  if (auth.mode === 'oauth2code') return {result: 'authorization-method-unsupported'};
  if (!nonempty(credentialID) || credentialID !== signRequest.credentialID) return {result: 'authorization-credential-mismatch'};
  const listed = objectIds(auth, 'objects');
  if (!listed) return {result: 'auth-objects-malformed'};
  return {result: listed.has(authObjectID) ? 'requestable' : 'challenge-object-unknown'};
}

export function readChallenge(response, signRequest, challengeRequest, reply) {
  const checked = checkChallengeRequest(response, signRequest, challengeRequest);
  if (checked.result !== 'requestable') return checked;
  if (reply === null) return {result: 'response-lost'};
  if (typeof reply !== 'object' || !httpStatus(reply.status)) return {result: 'response-status-invalid'};
  if ([201, 204].includes(reply.status)) return {result: 'challenge-sent'};
  if (reply.status !== 200) return {result: 'response-refused', status: reply.status};
  return {result: isObject(reply.body) && nonempty(reply.body.challenge) ? 'challenge-received' : 'challenge-malformed'};
}

// Makes every member that no rule reads throw.
function seal(o, names) {
  for (const k of isObject(o) ? Object.keys(o) : []) if (!names.includes(k)) Object.defineProperty(o, k, {enumerable: true, get() {throw new Error('member read');}});
  return o;
}

// One case. A reply behind a refused request is not read at all.
function run(c, refused = false) {
  const {response, signRequest, challengeRequest, reply} = structuredClone(c);
  seal(response, ['auth']);
  seal(response?.auth, ['mode', 'objects']);
  for (const x of Array.isArray(response?.auth?.objects) ? response.auth.objects : []) seal(x, ['id']);
  seal(signRequest, ['credentialID']);
  seal(challengeRequest, ['credentialID', 'authObjectID']);
  if (!Object.hasOwn(c, 'reply')) return checkChallengeRequest(response, signRequest, challengeRequest);
  seal(reply, refused ? [] : reply?.status === 200 ? ['status', 'body'] : ['status']);
  if (!refused && reply?.status === 200) seal(reply.body, ['challenge']);
  return readChallenge(response, signRequest, challengeRequest, reply);
}

// Replays challenge-recheck-cases.json: in every case with a reply the request is refused.
export function replayChallengeRecheckCases(doc) {
  const ids = new Set();
  for (const c of doc.cases) {
    assert(!ids.has(c.id), c.id);
    ids.add(c.id);
    let got;
    try {got = run(c, Object.hasOwn(c, 'reply'));} catch (e) {got = e.message;}
    assert.deepEqual(got, c.expect, c.id);
  }
  for (const [rule, n] of [['before-reply', 4], ['before-lost', 4], ['before-status', 4], ['identifier', 2]]) assert.equal(doc.cases.filter(c => c.rule === rule).length, n, rule);
  return doc.cases.length;
}

// Replays challenge-cases.json. The whole result is compared, so it holds nothing else.
export function replayChallengeCases(doc) {
  const ids = new Set();
  for (const c of doc.cases) {
    assert(!ids.has(c.id), c.id);
    ids.add(c.id);
    const result = run(c);
    assert(!JSON.stringify(result).includes('placeholder'), c.id + ' returns the challenge');
    assert.deepEqual(result, c.expect, c.id);
  }
  // Values that JSON cannot write.
  const {response, signRequest, challengeRequest, reply} = doc.cases.find(c => c.id === 'in-band-200'), request = [response, signRequest, challengeRequest];
  for (const i of [0, 1, 2]) assert.equal(checkChallengeRequest(...request.with(i, undefined)).result, 'request-malformed', 'not JSON: request');
  assert.equal(readChallenge(...request).result, 'response-status-invalid', 'not JSON: reply');
  for (const status of [NaN, 200n, new Number(200)]) assert.equal(readChallenge(...request, {...reply, status}).result, 'response-status-invalid', 'not JSON: status');
  for (const challenge of [undefined, new String('x')]) assert.equal(readChallenge(...request, {status: 200, body: {challenge}}).result, 'challenge-malformed', 'not JSON: challenge');
  for (const [rule, n] of [['request', 11], ['mode', 4], ['credential', 5], ['object', 13], ['type', 5], ['reply', 17], ['status', 25], ['body', 11], ['order', 7]]) assert.equal(doc.cases.filter(c => c.rule === rule).length, n, rule);
  return doc.cases.length;
}
