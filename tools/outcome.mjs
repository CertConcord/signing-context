import assert from 'node:assert/strict';
import {pushedUnread} from './pushed.mjs';
import {checkRevocationRequest, readRevocationReply} from './revocation.mjs';
import {isObject} from './serviceinfo.mjs';
import {acceptPoll, acceptSignHash, attributeResults} from './signresult.mjs';
import {checkSubmission, cmsOf, replayRecords, seal} from './submission.mjs';

// The client reads what follows a submission against the record of that submission. acceptSignHash and acceptPoll take the held
// state, the request and the responseID from the caller, so a response can be read against another signature than the one that was
// submitted. Here they come from one record, in the form that checkSubmission takes. exchanges has, in their order:
//   the signatures/signHash exchange   method, sentAt and reply
//   any signatures/signPolling ones    method, sentAt, request and reply
// reply is the HTTP status and the parsed JSON body, or null when no response arrived. sentAt is in whole seconds of the trusted clock.
//   1. form         a nonempty array of objects with these methods in this order, else exchanges-malformed. This is judged for all of
//                   them before anything else is read.
//   2. submission   checkSubmission at the sentAt of the first exchange: submittable, else its step and result. A result of the attributes does not end the check
//                   here: the replies are read all the same, and a signature that verifies gives that result with its exchange.
//   3. response     acceptSignHash with the held state and the request of the record.
//   4. each poll    sentAt is not before that of the exchange before it, else time-unavailable, which ends the check. Then clientData
//                   of the request is absent or a string and the client-ID form has no userID (section 4 of the draft), else
//                   poll-request-invalid; that form needs a clientIdLookup of true, else poll-request-mismatch. Then acceptPoll,
//                   with the responseID of the first response when that is pending, and with none otherwise. When the request
//                   passes and no response arrived the result is response-lost.
// The first accepted exchange gives the result, and of the later ones only the form is read. Without one it is the last exchange.
// A lost, refused or unusable response before it says nothing against a signature that verifies over the document of the record under
// its key. The result has the number of the exchange, from 0, and the status of a refusal, and no signature, ID or other value.
// userID beside an ordinary requestID is not checked: CSC forbids it only when the service itself authenticates the user, and the
// record does not show that. No time is compared with the present one. The result does not show that the record and the exchanges
// are what was sent and received, or that a response without a signature belongs to the request.
const first = 'signatures/signHash', poll = 'signatures/signPolling';
const formed = list => Array.isArray(list) && list.length > 0 && [...list].every((x, i) => isObject(x) && x.method === (i === 0 ? first : poll));

export function checkOutcome(record, exchanges) {
  if (!formed(exchanges)) return {result: 'exchanges-malformed'};
  const [{sentAt: now, reply}, ...polls] = exchanges, submission = checkSubmission(record, now);
  if (submission.result !== 'submittable' && !attributeResults.has(submission.result)) return submission;
  const {infoRequest, infoReply, document, settings, signRequest, clientIdLookup} = record;
  const held = {request: infoRequest, response: infoReply.body, credentialID: infoRequest.credentialID, document, settings, now, ...cmsOf(record)};
  let got = numbered(0, acceptSignHash(held, signRequest, reply)), before = now;
  if (got.result === 'response-pending') held.responseID = reply.body.responseID;
  for (const [i, x] of polls.entries()) {
    if (got.result === 'accepted' || attributeResults.has(got.result)) break;
    if (!Number.isSafeInteger(x.sentAt) || x.sentAt < before) return numbered(i + 1, {result: 'time-unavailable'});
    before = x.sentAt;
    got = numbered(i + 1, readPoll(held, signRequest, clientIdLookup, x));
  }
  return got;
}

const numbered = (exchange, {result, status}) => ({exchange, result, ...(status !== undefined && {status})});

function readPoll(held, signRequest, clientIdLookup, {request, reply}) {
  if (isObject(request)) {
    const clientForm = typeof request.requestID === 'string' && request.requestID.startsWith('sc1:');
    if (Object.hasOwn(request, 'clientData') && typeof request.clientData !== 'string' || clientForm && Object.hasOwn(request, 'userID')) return {result: 'poll-request-invalid'};
    if (clientForm && clientIdLookup !== true) return {result: 'poll-request-mismatch'};
  }
  const got = acceptPoll(held, signRequest, {requestID: request?.requestID, status: reply?.status, get body() {return reply?.body;}});
  return got.result === 'poll-status-invalid' && reply === null ? {result: 'response-lost'} : got;
}

// Replays outcome-cases.json. Records and changes have the form of submission-cases.json; signaturesFrom in a body names the case of
// signhash-result-cases.json whose signatures the body has. A value that must not be read throws: what checkSubmission does not read,
// the members of a body that has another status than 200, the userID and unknown members of a poll, and everything but the method
// after the exchange that is expected to be accepted.
export function replayOutcomeCases(doc, resultDoc, serviceDoc, certKeyDoc, ekuDoc) {
  const {build, find} = replayRecords({...doc, cases: []}, doc.records, resultDoc, serviceDoc, certKeyDoc), ids = new Set();
  const members = (o, closed) => {for (const k of isObject(o) ? Object.keys(o) : []) if (closed(k)) Object.defineProperty(o, k, {enumerable: true, get() {throw new Error('must not be read: ' + k);}});};
  const parent = (o, path) => path.slice(0, -1).reduce((x, k) => x[k], o);
  const prepare = c => {
    let record = build(c.record);
    for (const [path, value] of structuredClone(c.set ?? [])) {
      if (path.length === 0) record = value;
      else parent(record, path)[path.at(-1)] = value;
    }
    for (const path of c.remove ?? []) delete parent(record, path)[path.at(-1)];
    const exchanges = structuredClone(c.exchanges);
    for (const x of Array.isArray(exchanges) ? exchanges : []) {
      const body = x?.reply?.body;
      if (isObject(body) && Object.hasOwn(body, 'signaturesFrom')) {
        body.signatures = find(resultDoc, body.signaturesFrom).signResponse.signatures;
        delete body.signaturesFrom;
      }
    }
    return {record, exchanges};
  };
  for (const c of doc.cases) {
    assert(!ids.has(c.id), c.id);
    ids.add(c.id);
    const {record, exchanges} = prepare(c), {step, result, exchange} = c.expect;
    seal(record, (step ?? 'signing-authorization') === 'signing-authorization', step === undefined || result === 'authorization-used');
    for (const [i, x] of (Array.isArray(exchanges) ? exchanges : []).entries()) {
      if (result === 'exchanges-malformed' || step !== undefined && i > 0 || result === 'accepted' && i > exchange) members(x, k => k !== 'method');
      else {
        members(x, k => !['method', 'sentAt', 'request', 'reply'].includes(k));
        members(x.request, k => !['requestID', 'clientData'].includes(k));
        members(x.reply, k => !['status', 'body'].includes(k));
        if (x.reply?.status !== 200) members(x.reply?.body, () => true);
        if (typeof x.reply === 'object' && x.reply !== null && x.reply.status !== 200) Object.defineProperty(x.reply, 'body', {configurable: true, enumerable: true, get() {throw new Error('body read');}});
      }
    }
    let got;
    try {got = checkOutcome(record, exchanges);} catch (e) {throw new Error(e.message + ': ' + c.id, {cause: e});}
    assert.deepEqual(got, c.expect, c.id);
  }
  // Values that JSON cannot write.
  const record = build('explicit'), {exchanges: [x]} = prepare(doc.cases.find(c => c.id === 'response-signature-explicit'));
  assert.deepEqual(checkOutcome(record, [x, ,]), {result: 'exchanges-malformed'}, 'not JSON: hole');
  assert.deepEqual(checkOutcome(record, [Object.assign([], x)]), {result: 'exchanges-malformed'}, 'not JSON: array with a method');
  assert.deepEqual(checkOutcome(record, [{...x, reply: undefined}]), {exchange: 0, result: 'response-status-invalid'}, 'not JSON: reply');
  assert.deepEqual(checkOutcome(record, [{...x, sentAt: NaN}]), {step: 'validity', result: 'time-unavailable'}, 'not JSON: sentAt');
  // The settings reach the check of the response too. The certificate has the key of the record and a purpose that needs the setting.
  const {settings, certificate} = find(ekuDoc, 'example-purpose-in-list');
  record.infoReply.body.cert.certificates = [ekuDoc.certificates[certificate.variant].der];
  assert.deepEqual(checkOutcome({...record, settings}, [x]), {exchange: 0, result: 'accepted'}, 'settings');
  return doc.cases.length;
}

// Replays revocation-cases.json. cases go through checkSubmission like those of submission-cases.json. requests go through
// checkRevocationRequest, replies through readRevocationReply, and outcomes through checkOutcome. A value that must not be read throws:
// in requests every member of the record but the authorization and, for auth/revoke, the info reply, the reply of the revocation and
// the values that pushedUnread names; in replies everything but the status.
export function replayRevocationCases(doc, resultDoc, serviceDoc, certKeyDoc) {
  const {build, find} = replayRecords(doc, doc.records, resultDoc, serviceDoc, certKeyDoc), ids = new Set(doc.cases.map(c => c.id));
  const trap = (o, k) => Object.defineProperty(o, k, {enumerable: true, get() {throw new Error('must not be read: ' + k);}});
  const other = (o, ...names) => {for (const k of isObject(o) ? Object.keys(o) : []) if (!names.includes(k)) trap(o, k);};
  const changed = c => {
    let record = build(c.record);
    for (const [path, value] of structuredClone(c.set ?? [])) {
      if (path.length === 0) record = value;
      else path.slice(0, -1).reduce((x, k) => x[k], record)[path.at(-1)] = value;
    }
    for (const path of c.remove ?? []) delete path.slice(0, -1).reduce((x, k) => x[k], record)[path.at(-1)];
    return record;
  };
  const run = (c, check) => {
    assert(!ids.has(c.id), c.id);
    ids.add(c.id);
    let got;
    try {got = check();} catch (e) {throw new Error(e.message + ': ' + c.id, {cause: e});}
    assert.deepEqual(got, c.expect, c.id);
  };
  for (const c of doc.requests) {
    const record = changed(c), revocation = structuredClone(c.revocation), {request} = revocation ?? {};
    other(record, 'explicit', 'oauth2code', ...(revocation?.method === 'auth/revoke' ? ['serviceReply'] : []));
    other(record?.explicit);
    other(record?.oauth2code, 'sentAt', 'reply');
    other(record?.oauth2code?.reply, 'status', 'body');
    other(record?.oauth2code?.reply?.body, 'access_token');
    other(revocation, 'method', 'sentAt', 'request');
    for (const p of Array.isArray(request) ? request : []) if (Array.isArray(p) && pushedUnread.includes(p[0])) trap(p, 1);
    if (isObject(request)) other(request, 'token', 'token_type_hint', 'clientData');
    run(c, () => checkRevocationRequest(record, revocation));
  }
  for (const c of doc.replies) {
    const reply = structuredClone(c.reply);
    other(reply, 'status');
    run(c, () => readRevocationReply(reply));
  }
  for (const c of doc.outcomes) {
    const exchanges = structuredClone(c.exchanges);
    for (const {reply} of exchanges) if (reply) reply.body = {signatures: find(resultDoc, reply.body.signaturesFrom).signResponse.signatures};
    run(c, () => checkOutcome(seal(changed(c), c.expect.step === undefined, c.expect.step === undefined), exchanges));
  }
  // Values that JSON cannot write.
  const record = changed({record: 'token', set: [[['serviceReply', 'body', 'methods'], ['auth/revoke']]]}), {request} = doc.requests.find(c => c.id === 'request-token-json').revocation;
  for (const k of ['token', 'token_type_hint', 'clientData'])
    assert.deepEqual(checkRevocationRequest(record, {method: 'auth/revoke', sentAt: doc.now, request: {...request, [k]: undefined}}), {result: 'revocation-request-invalid'}, 'not JSON: ' + k);
  assert.deepEqual(checkSubmission({...record, revocation: undefined}, doc.now), {step: 'record', result: 'record-malformed'}, 'not JSON: revocation');
  const {revocation} = doc.requests.find(c => c.id === 'request-token-json');
  assert.deepEqual(checkRevocationRequest(record, Object.assign([], revocation)), {result: 'revocation-malformed'}, 'not JSON: array with a method');
  assert.deepEqual(checkRevocationRequest({...record, serviceReply: {status: 200, body: Object.assign([], record.serviceReply.body)}}, revocation), {result: 'service-info-malformed'}, 'not JSON: array with methods');
  assert.deepEqual(readRevocationReply(Object.assign([], {status: 204})), {result: 'response-status-invalid'}, 'not JSON: array with a status');
  assert.deepEqual(readRevocationReply(undefined), {result: 'response-status-invalid'}, 'not JSON: reply');
  assert.deepEqual(readRevocationReply({status: NaN}), {result: 'response-status-invalid'}, 'not JSON: status');
  return doc.requests.length + doc.replies.length + doc.cases.length + doc.outcomes.length;
}

// Replays refresh-revocation-cases.json with the records of revocation-cases.json. cases go through checkSubmission, which reads neither
// the request of a revocation nor the value of refresh_token. In requests a member of the record that is not needed throws, and so does
// a refresh_token that the case names in unread.
export function replayRefreshRevocationCases(doc, revocationDoc, resultDoc, serviceDoc, certKeyDoc) {
  const {build} = replayRecords(doc, revocationDoc.records, resultDoc, serviceDoc, certKeyDoc), ids = new Set(doc.cases.map(c => c.id));
  const trap = (o, k) => Object.defineProperty(o, k, {enumerable: true, get() {throw new Error('must not be read: ' + k);}});
  const other = (o, ...names) => {for (const k of isObject(o) ? Object.keys(o) : []) if (!names.includes(k)) trap(o, k);};
  for (const c of doc.requests) {
    assert(!ids.has(c.id), c.id);
    ids.add(c.id);
    const record = build(c.record), revocation = structuredClone(c.revocation);
    for (const [path, value] of structuredClone(c.set ?? [])) path.slice(0, -1).reduce((x, k) => x[k], record)[path.at(-1)] = value;
    for (const path of c.remove ?? []) delete path.slice(0, -1).reduce((x, k) => x[k], record)[path.at(-1)];
    other(record, 'explicit', 'oauth2code', ...(revocation.method === 'auth/revoke' ? ['serviceReply'] : []));
    other(record.explicit);
    other(record.oauth2code, 'sentAt', 'reply');
    other(record.oauth2code?.reply, 'status', 'body');
    other(record.oauth2code?.reply.body, ...['access_token', 'refresh_token'].filter(k => !c.unread?.includes(k)));
    let got;
    try {got = checkRevocationRequest(record, revocation);} catch (e) {throw new Error(e.message + ': ' + c.id, {cause: e});}
    assert.deepEqual(got, c.expect, c.id);
  }
  return doc.requests.length + doc.cases.length;
}
