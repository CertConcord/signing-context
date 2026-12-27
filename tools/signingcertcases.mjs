import assert from 'node:assert/strict';
import {certifiedKey} from './certkey.mjs';
import {externalMu, parameterSets, verifyPure} from './mu.mjs';
import {checkOutcome} from './outcome.mjs';
import {signingCertificateResults} from './signingcert.mjs';
import {acceptPoll, acceptResult, acceptSignHash, attributeResults, checkSignRequest} from './signresult.mjs';
import {alone, checkSubmission, replayRecords, seal} from './submission.mjs';

// signing-certificate-cases.json: signed attributes with signing-certificate-v2 or signing-certificate, in the check of the request, in each reader of a
// signature, in the check before submission and in the reading of what follows it. wrong and late name a fault of the client beside the attribute, reply and
// exchanges what the service answers.
const rules = {accepted: 13, algorithm: 13, both: 9, digest: 27, form: 50, issuer: 18, later: 14, 'not-run': 2, order: 16, outcome: 15, parameters: 6, reader: 23, repeated: 6, submission: 10};
const wrong = {
  algorithm: {signAlgo: '2.16.840.1.101.3.4.3.18'}, mode: {operationMode: 'X'}, credential: {credentialID: 'credential-02'}, 'client-data': {clientData: 1},
  'validity-period': {operationMode: 'A', validity_period: 0}, 'response-uri': {operationMode: 'A', response_uri: ''}
};
const clientData = 'sc1:AAECAwQFBgcICQoLDA0ODw', passing = ['ready', 'accepted', 'submittable'];

// Runs a case by its call, also those of algorithm-protection-cases.json. digestAlgorithm is that of cms, and SHA-512 when a case has none. docs has the earlier corpora: result, submission, outcome, service and certKey.
export function signingCertificateCalls(doc, docs) {
  const der = name => docs.certKey.certificates[name].der, plain = '1.2.840.113549.1.7.1', sha512 = '2.16.840.1.101.3.4.2.3';
  const cmsOf = c => {
    if (c.cms === 'none') return {};
    const signedAttributes = c.cms !== 'plain', content = signedAttributes ? doc.content : Buffer.from(c.document, 'hex').toString('base64');
    return {cms: {content, contentType: plain, digestAlgorithm: c.digestAlgorithm ?? sha512, signedAttributes}};
  };
  const hashOf = c => {
    const {publicKey} = certifiedKey(Buffer.from(der('rfc9881-c3-' + c.set), 'base64')), document = Buffer.from(c.document, 'hex');
    return externalMu(publicKey, c.wrong === 'hash' ? Buffer.concat([document, Buffer.alloc(1)]) : document, Buffer.alloc(0));
  };
  // The accepted result for the parameter set, with the document of the case and its external mu as the hash.
  const input = (c, more) => {
    const {held, signRequest} = structuredClone(docs.result.cases.find(x => x.id === 'accepted-' + c.set));
    held.response.cert.certificates = held.response.cert.certificates.map(x => der(x.certificate));
    Object.assign(held, {document: Buffer.from(c.document, 'hex').toString('base64'), credentialID: 'credential-01'}, cmsOf(c));
    Object.assign(signRequest, {hashes: [hashOf(c).toString('base64')], credentialID: 'credential-01'}, more, wrong[c.wrong]);
    return [held, signRequest];
  };
  const other = Object.values(doc.signatures).find(x => x.set === 'ml-dsa-44');
  const signed = c => {
    const s = c.reply === 'other-signature' ? other : Object.values(doc.signatures).find(x => x.document === c.document && x.set === c.set);
    return {signatures: [s.signature]};
  };
  const body = (c, reply) => reply === 'pending' ? {responseID: 'r-1'} : reply === 'unresolved' ? {outcomeState: 'unresolved'} : signed({...c, reply});
  const response = (c, reply) => reply === 'lost' ? null : reply === 'refused' ? {status: 500, body: {}} : {status: 200, body: body(c, reply)};
  const answer = (c, reply) => reply === 'pending' ? {status: 202} : response(c, reply);
  // A record of an earlier corpus with the document of the case; its hash changes wherever the record has it.
  const record = (c, name, records) => {
    const {build} = replayRecords({now: docs.submission.now, cases: []}, records, docs.result, docs.service, docs.certKey), r = build(name);
    const old = Buffer.from(r.signRequest.hashes[0], 'base64'), hash = hashOf(c);
    const {infoReply, serviceReply, ...rest} = r;
    const text = JSON.stringify(rest).replaceAll(old.toString('base64'), hash.toString('base64')).replaceAll(old.toString('base64url'), hash.toString('base64url'));
    const out = {infoReply, serviceReply, ...JSON.parse(text), document: Buffer.from(c.document, 'hex').toString('base64'), ...cmsOf(c)};
    Object.assign(out.signRequest, wrong[c.wrong]);
    if (c.late === 'signing-authorization') out.signRequest.SAD = 'placeholder-sad-9';
    if (c.late === 'authorization') out.explicit.request.credentialID = 'credential-02';
    return out;
  };
  const request = c => checkSignRequest(...input(c));
  const submission = name => c => {
    const {now} = docs.submission, r = seal(record(c, name, docs.submission.records), c.expect.step !== 'authorization-request' && c.wrong === undefined), got = checkSubmission(r, now);
    // Each step alone: the one that is named gives the result, and the check of the request gives what it gives for the document outside a record.
    const direct = request(c).result;
    for (const [step, [pass, check]] of alone(r, now)) {
      assert.equal(check().result, step === 'sign-request' ? direct : step === got.step ? got.result : pass, `${c.id} alone: ${step}`);
      if (step === got.step && !attributeResults.has(got.result)) break;
    }
    return got;
  };
  return {
    'sign-request': request,
    result: c => acceptResult(...input(c, {operationMode: 'A'}), body(c, c.reply)),
    signhash: c => acceptSignHash(...input(c, {operationMode: 'A'}), response(c, c.reply)),
    poll: c => {
      const lookup = c.reply === 'unresolved', [held, signRequest] = input(c, {operationMode: 'A', ...(lookup && {clientData})});
      return acceptPoll({...held, responseID: 'r-1'}, signRequest, {requestID: lookup ? clientData : 'r-1', ...answer(c, c.reply)});
    },
    'submission-explicit': submission('explicit'),
    'submission-token': submission('token'),
    outcome: c => {
      const r = record(c, c.lookup ? 'explicit-lookup' : 'mode-a', docs.outcome.records), sentAt = docs.submission.now + 60;
      const requestID = c.lookup ? r.signRequest.clientData : 'r-1';
      return checkOutcome(r, c.exchanges.map((reply, i) => i === 0 ? {method: 'signatures/signHash', sentAt, reply: response(c, reply)}
        : {method: 'signatures/signPolling', sentAt: sentAt + i, request: {requestID}, reply: answer(c, reply)}));
    }
  };
}

export const short = ({step, exchange, result, status}, single) => single ? {result} : {...(step !== undefined && {step}), ...(exchange !== undefined && {exchange}), result, ...(status !== undefined && {status})};

export function replaySigningCertificateCases(doc, docs) {
  const ids = new Map(doc.cases.map(c => [c.id, c])), inputs = new Set(), run = signingCertificateCalls(doc, docs);
  assert.equal(ids.size, doc.cases.length, 'repeated id');
  for (const [name, {set, document, signature}] of Object.entries(doc.signatures)) {
    const {publicKey, algo} = certifiedKey(Buffer.from(docs.certKey.certificates['rfc9881-c3-' + set].der, 'base64'));
    assert(verifyPure(parameterSets.get(algo), publicKey, Buffer.from(document, 'hex'), Buffer.from(signature, 'base64')), name);
  }
  for (const c of doc.cases) {
    const {id, rule, twin, expect, ...rest} = c, key = JSON.stringify(rest);
    assert(Object.hasOwn(rules, rule) && Object.hasOwn(run, c.call), id);
    assert(!inputs.has(key), id + ' has the input of another case');
    inputs.add(key);
    assert.deepEqual(short(run[c.call](c), !['submission-explicit', 'submission-token', 'outcome'].includes(c.call)), expect, `${id} (${rule})`);
    // Every refusal of the attribute has a case that is nearest to it and passes.
    assert.equal(signingCertificateResults.has(expect.result), twin !== undefined, id + ' twin');
    if (twin !== undefined) assert(ids.get(twin)?.call === c.call && passing.includes(ids.get(twin).expect.result), id + ' twin');
  }
  for (const [rule, n] of Object.entries(rules)) assert.equal(doc.cases.filter(c => c.rule === rule).length, n, rule);
  for (const call of Object.keys(run)) assert(doc.cases.some(c => c.call === call), call);
  for (const result of signingCertificateResults) assert(doc.cases.some(c => c.expect.result === result), result);
  return doc.cases.length;
}
