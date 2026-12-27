import assert from 'node:assert/strict';
import {certifiedKey} from './certkey.mjs';
import {checkChain} from './chain.mjs';
import {selectCertificate} from './credinfo.mjs';
import {acceptPoll, acceptResult, acceptSignHash, checkSignRequest} from './signresult.mjs';
import {edited} from './slhdsachain.mjs';
import {checkSubmission, replayRecords} from './submission.mjs';
import {checkValidity} from './validity.mjs';

// private-key-period-cases.json: a certificate with a privateKeyUsagePeriod, in the validity check, in every check that calls it and in three
// that do not read the extension. Each case edits the certificate of an input that is accepted without the edits.
const rules = {period: 24, form: 43, order: 19, callers: 31, 'not-read': 6};

// Runs a case by its call. docs has the earlier corpora: result, poll, submission, service, certKey and chain.
export function privateKeyPeriodCalls(docs) {
  const named = (d, id) => structuredClone(d.cases.find(c => c.id === id));
  const certificate = x => Buffer.from(docs.certKey.certificates[x.certificate].der, 'base64');
  const {build} = replayRecords({now: docs.submission.now, cases: []}, docs.submission.records, docs.result, docs.service, docs.certKey);
  const change = (der, edits) => edits.reduce((d, e) => edited(d, e.path, e), der).toString('base64');
  // The input of the accepted result, with the edited certificate, the members of cert and the clock of a case.
  const held = (c, base = named(docs.result, 'accepted-ml-dsa-44')) => {
    const h = base.held;
    h.response.cert = {...h.response.cert, ...c.cert, certificates: h.response.cert.certificates.map(x => change(certificate(x), c.edits))};
    return {held: {...h, now: c.now, credentialID: 'credential-01'}, signRequest: {...base.signRequest, credentialID: 'credential-01'}, signResponse: base.signResponse};
  };
  const submission = name => c => {
    const record = build(name), {cert} = record.infoReply.body;
    cert.certificates = cert.certificates.map(x => change(Buffer.from(x, 'base64'), c.edits));
    const got = checkSubmission(record, c.now);
    assert.equal(got.step, got.result === 'submittable' ? undefined : 'validity', c.id);
    return got;
  };
  return {
    validity: c => {const {held: h} = held(c); return checkValidity(h.request, h.response, c.now);},
    'submission-explicit': submission('explicit'),
    'submission-token': submission('token'),
    'sign-request': c => {const x = held(c); return checkSignRequest(x.held, x.signRequest);},
    result: c => {const x = held(c); return acceptResult(x.held, x.signRequest, x.signResponse);},
    'late-result': c => {const x = held(c); assert(c.arrivedAt > c.now, c.id); return acceptResult(x.held, x.signRequest, x.signResponse, undefined, c.arrivedAt);},
    signhash: c => {const x = held(c); return acceptSignHash(x.held, x.signRequest, {status: 200, body: x.signResponse});},
    poll: c => {
      const x = held(c), {request, heldResponseID, poll} = named(docs.poll, 'accepted-server-id-ml-dsa-44');
      return acceptPoll({...x.held, responseID: heldResponseID}, {...x.signRequest, ...request}, {...poll, body: x.signResponse});
    },
    'certified-key': c => certifiedKey(Buffer.from(held(c).held.response.cert.certificates[0], 'base64')),
    selection: c => {const {held: h} = held(c); return selectCertificate(h.request, h.response);},
    issuer: c => {
      const list = ['ee-by-ca1', 'ca1-by-root'].map(x => Buffer.from(docs.chain.certificates[x].der, 'base64'));
      const response = {key: {status: 'enabled', algo: ['2.16.840.1.101.3.4.3.17']}, cert: {certificates: [list[0].toString('base64'), change(list[1], c.edits)]}};
      return checkChain({certificates: 'chain'}, response);
    }
  };
}

export function replayPrivateKeyPeriodCases(doc, docs) {
  const ids = new Set(), inputs = new Set(), run = privateKeyPeriodCalls(docs);
  for (const c of doc.cases) {
    assert(!ids.has(c.id) && Object.hasOwn(rules, c.rule) && Object.hasOwn(run, c.call), c.id);
    ids.add(c.id);
    const input = JSON.stringify([c.call, c.now, c.cert, c.edits]);
    assert(!inputs.has(input), c.id + ' has the input of another case');
    inputs.add(input);
    assert.equal(run[c.call](c).result, c.expect, c.id);
  }
  for (const [rule, n] of Object.entries(rules)) assert.equal(doc.cases.filter(c => c.rule === rule).length, n, rule);
  for (const call of Object.keys(run)) assert(doc.cases.some(c => c.call === call), call);
  return ids.size;
}
