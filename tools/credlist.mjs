import assert from 'node:assert/strict';
import {element, selectCertificate} from './credinfo.mjs';
import {noBody} from './discovery.mjs';
import {isObject} from './serviceinfo.mjs';
import {checkSubmission, replayRecords} from './submission.mjs';

// The client takes the signing credential from the reply to its credentials/list request (CSC API 2.2.0 section 11.6). An entry of
// credentialInfos has the members that credentials/info returns (section 11.7), and its credentialID beside them. credentialID is
// the one that the client wants to use. The checks run in this order:
//   1. request         an object.
//   2. credentialID    a nonempty string.
//   3. credentialInfo  the Boolean true. Without it the service returns no entries and ignores certificates, certInfo and authInfo.
//   4. members         certificates, certInfo and authInfo as in the credentials/info request; onlyValid, when present, a Boolean;
//                      userID, when present, a nonempty string. lang, clientData and unknown members are not read.
//   5. status          as for credentials/info: only the body of a 200 is read.
//   6. body            an object. credentialIDs is an array of strings; credentialInfos, when present, an array of objects; onlyValid,
//                      when present, a Boolean.
//   7. credentialIDs   lists the credentialID. CSC does not say that the two arrays agree; this one is REQUIRED, so it decides.
//   8. entry           exactly one has the same string as its credentialID. Two with the same contents are refused too. Of the other
//                      entries only the credentialID is read, so a fault in one of them does not stop the use of this credential.
//   9. selection       selectCertificate on that entry; its result passes through.
// selected also returns infoRequest and infoReply, the credentials/info request and reply that say the same, for the checks that
// follow. infoReply holds a copy of the members of the entry that the credentialInfo table defines, so a later change of the list does not reach
// them, and an unknown member is left out. A member that has an array or an object in place of its text or number gets an empty one, which the
// checks refuse or do not read like the other one. So the depth of what is copied has a limit that the service cannot change.
// onlyValid changes no result. A reply with true says that the service returns only credentials that can sign; the client still
// checks the key status here and the validity later.
const isText = s => typeof s === 'string' && s.length > 0;
const isBoolean = b => typeof b === 'boolean';
// The shape of what is copied: null for a text, number or Boolean. CSC leaves the members of an authentication object open.
const ANY = {}, texts = (...names) => Object.fromEntries(names.map(n => [n, null]));
const ENTRY = {
  ...texts('credentialID', 'description', 'signatureQualifier', 'SCAL', 'multisign', 'lang'),
  key: {...texts('status', 'len', 'curve'), algo: [null]},
  cert: {...texts('status', 'issuerDN', 'serialNumber', 'subjectDN', 'validFrom', 'validTo'), certificates: [null], qcStatements: [null], policy: [null]},
  auth: {...texts('mode', 'expression'), objects: [ANY]}
};
function copyOf(value, shape) {
  if (value === null || typeof value !== 'object') return value;
  if (Array.isArray(value)) return Array.isArray(shape) ? value.map(x => copyOf(x, shape[0])) : [];
  if (shape === null || Array.isArray(shape)) return {};
  const names = shape === ANY ? Object.keys(value) : Object.keys(shape).filter(k => Object.hasOwn(value, k));
  return Object.fromEntries(names.map(k => [k, copyOf(value[k], shape[k] ?? null)]));
}

function isList(body) {
  if (!isObject(body)) return false;
  const {credentialIDs, credentialInfos} = body, has = k => Object.hasOwn(body, k);
  return Array.isArray(credentialIDs) && credentialIDs.every(x => typeof x === 'string')
    && (!has('credentialInfos') || Array.isArray(credentialInfos) && credentialInfos.every(isObject)) && (!has('onlyValid') || isBoolean(body.onlyValid));
}

export function readCredentialList(listRequest, reply, credentialID, settings = {}) {
  if (!isObject(listRequest)) return {result: 'request-malformed'};
  if (!isText(credentialID)) return {result: 'request-credential-invalid'};
  if (listRequest.credentialInfo !== true) return {result: 'request-credential-info-invalid'};
  const has = k => Object.hasOwn(listRequest, k);
  if (has('certificates') && !['none', 'single', 'chain'].includes(listRequest.certificates)) return {result: 'request-certificates-invalid'};
  if (['certInfo', 'authInfo', 'onlyValid'].some(k => has(k) && !isBoolean(listRequest[k])) || has('userID') && !isText(listRequest.userID)) return {result: 'request-member-invalid'};
  const unread = noBody(reply);
  if (unread) return unread;
  if (!isList(reply.body)) return {result: 'list-malformed'};
  const {credentialIDs, credentialInfos = []} = reply.body;
  if (!credentialIDs.includes(credentialID)) return {result: 'credential-not-listed'};
  const entries = credentialInfos.filter(x => x.credentialID === credentialID);
  if (entries.length === 0) return {result: 'credential-info-missing'};
  if (entries.length > 1) return {result: 'credential-info-repeated'};
  const infoRequest = {credentialID};
  for (const k of ['certificates', 'certInfo', 'authInfo']) if (has(k)) infoRequest[k] = listRequest[k];
  const infoReply = {status: 200, body: copyOf(entries[0], ENTRY)};
  const got = selectCertificate(infoRequest, infoReply.body, settings);
  return got.result === 'selected' ? {...got, infoRequest, infoReply} : got;
}

const results = ['selected', 'request-malformed', 'request-credential-invalid', 'request-credential-info-invalid', 'request-certificates-invalid',
  'request-member-invalid', 'response-lost', 'response-status-invalid', 'response-refused', 'list-malformed', 'credential-not-listed',
  'credential-info-missing', 'credential-info-repeated'];

// Replays credential-list-cases.json. A case sets and removes members of the base exchange. A case of `through` puts the response of a
// case of the credentials/info corpora in a list, and gives the result of that case. A case of `flow` puts the credentials/info body
// of a record of submission-cases.json in a list and gives what is returned back to the record.
export function replayCredentialListCases(doc, infoDoc, authorizationDoc, submissionDoc, resultDoc, serviceDoc, certKeyDoc, ekuDoc) {
  const ids = new Set(), add = c => {assert(!ids.has(c.id), c.id); ids.add(c.id);};
  const named = (id, run) => {try {return run();} catch (e) {throw new Error(e.message + ': ' + id, {cause: e});}};
  const withCertificates = body => {
    if (Array.isArray(body?.cert?.certificates)) body.cert.certificates = body.cert.certificates.map(x => typeof x === 'string' ? x : element(x, certKeyDoc));
    return body;
  };
  const build = (c = {}) => {
    const x = structuredClone(doc.base), parent = path => path.slice(0, -1).reduce((o, k) => o[k], x);
    for (const [path, value] of c.set ?? []) parent(path)[path.at(-1)] = structuredClone(value);
    for (const path of c.remove ?? []) {
      assert(Object.hasOwn(parent(path), path.at(-1)), c.id);
      delete parent(path)[path.at(-1)];
    }
    if (Array.isArray(x.reply?.body?.credentialInfos)) x.reply.body.credentialInfos.forEach(withCertificates);
    return x;
  };
  const read = (x, settings) => readCredentialList(x.request, x.reply, x.credentialID, settings);
  // What selected must be: the selection from the entry alone, and the request and reply that the case writes out.
  const selected = (infoRequest, body) => ({...selectCertificate(infoRequest, body), infoRequest, infoReply: {status: 200, body}});
  for (const c of doc.cases) {
    add(c);
    const x = build(c), got = named(c.id, () => read(x));
    if (c.expect.result !== 'selected') {
      assert.deepEqual(got, c.expect, c.id);
      continue;
    }
    const {entry, infoRequest, algo} = c.expect;
    assert.deepEqual(got, selected(infoRequest, x.reply.body.credentialInfos[entry]), c.id);
    assert.equal(got.algo, algo, c.id);
  }
  const find = (d, id) => {const c = d.cases.find(x => x.id === id); assert(c, id); return c;};
  for (const c of doc.through) {
    add(c);
    const own = c.members ? find(authorizationDoc, c.of) : find(infoDoc, c.of), base = c.members ? find(infoDoc, own.base) : own;
    const credentialID = doc.base.credentialID, body = {credentialID, ...withCertificates(structuredClone(base.response)), ...own.members};
    const reply = {status: 200, body: {credentialIDs: [credentialID], credentialInfos: [body]}};
    const got = named(c.id, () => readCredentialList({credentialInfo: true, ...base.request}, reply, credentialID));
    assert.equal(got.result, own.expect, c.id);
    if (c.expect !== undefined) assert.equal(got.result, c.expect, c.id);
    assert.deepEqual(got, own.expect === 'selected' ? selected({credentialID, ...base.request}, body) : selectCertificate(base.request, body), c.id);
  }
  const {build: record} = replayRecords({...submissionDoc, cases: []}, submissionDoc.records, resultDoc, serviceDoc, certKeyDoc);
  for (const c of doc.flow) {
    add(c);
    const r = record(c.record), {credentialID, ...members} = r.infoRequest, {body} = r.infoReply;
    const reply = {status: 200, body: {credentialIDs: [c.other, credentialID], credentialInfos: [{credentialID: c.other, ...body}, {credentialID, ...body}], ...c.reply}};
    const {result, infoRequest, infoReply} = named(c.id, () => readCredentialList({credentialInfo: true, ...members, ...c.request}, reply, credentialID, r.settings));
    assert.equal(result, 'selected', c.id);
    const signRequest = {...r.signRequest, ...c.signRequest};
    assert.deepEqual(checkSubmission({...r, infoRequest, infoReply, signRequest}, c.now ?? submissionDoc.now), c.expect, c.id);
  }
  // Values that JSON cannot write.
  for (const [name, change, expect] of [
    ['request', x => {x.request = undefined;}, 'request-malformed'], ['credentialID', x => {x.credentialID = new String(x.credentialID);}, 'request-credential-invalid'],
    ['credentialInfo', x => {x.request.credentialInfo = new Boolean(true);}, 'request-credential-info-invalid'], ['certificates', x => {x.request.certificates = undefined;}, 'request-certificates-invalid'],
    ['certInfo', x => {x.request.certInfo = undefined;}, 'request-member-invalid'], ['userID', x => {x.request.userID = undefined;}, 'request-member-invalid'],
    ['reply', x => {x.reply = undefined;}, 'response-status-invalid'], ['onlyValid of the reply', x => {x.reply.body.onlyValid = undefined;}, 'list-malformed'],
    ['credentialInfos', x => {x.reply.body.credentialInfos = undefined;}, 'list-malformed'], ['array with the members of a body', x => {x.reply.body = Object.assign([], x.reply.body);}, 'list-malformed']]) {
    const x = build();
    change(x);
    assert.deepEqual(read(x), {result: expect}, 'not JSON: ' + name);
  }
  // A later change of the list or of its request does not reach what was returned.
  const x = build(), got = read(x), before = structuredClone({infoRequest: got.infoRequest, infoReply: got.infoReply});
  x.reply.body.credentialInfos[1].key.status = 'disabled';
  x.reply.body.credentialInfos[1].cert.certificates.length = 0;
  x.request.certificates = 'none';
  assert.deepEqual({infoRequest: got.infoRequest, infoReply: got.infoReply}, before, 'a copy');
  // Of another entry only the credentialID is read.
  const y = build();
  for (const k of Object.keys(y.reply.body.credentialInfos[0])) {
    if (k !== 'credentialID') Object.defineProperty(y.reply.body.credentialInfos[0], k, {enumerable: true, get() {throw new Error('another entry was read');}});
  }
  assert.equal(read(y).result, 'selected', 'another entry');
  // The settings reach the certificate check.
  const {settings, certificate} = find(ekuDoc, 'example-purpose-in-list'), z = build();
  z.reply.body.credentialInfos[1].cert.certificates = [ekuDoc.certificates[certificate.variant].der];
  assert.equal(read(z, settings).result, 'selected', 'settings');
  assert.equal(read(z).result, 'eku-not-document-signing', 'no settings');
  for (const r of results) assert(doc.cases.some(c => c.expect.result === r), r);
  // Every case of the two corpora, except the response that is no object, and every record.
  const all = d => d.cases.filter(c => c.response !== null).map(c => c.id);
  assert.deepEqual([doc.through.filter(c => !c.members).map(c => c.of), doc.through.filter(c => c.members).map(c => c.of)], [all(infoDoc), all(authorizationDoc)], 'through');
  assert.deepEqual(doc.flow.filter(c => c.expect.result === 'submittable').map(c => c.record), Object.keys(submissionDoc.records), 'flow');
  return ids.size;
}
