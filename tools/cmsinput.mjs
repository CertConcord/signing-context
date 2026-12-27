import assert from 'node:assert/strict';
import {certifiedKey} from './certkey.mjs';
import {externalMu, parameterSets, verifyPure} from './mu.mjs';
import {acceptPoll, acceptResult, acceptSignHash, checkSignRequest} from './signresult.mjs';
import {alone, checkSubmission, replayRecords, seal} from './submission.mjs';

// cms-input-cases.json: the document bytes of a signature for CMS, in the check of the request, in the readers of a signature and in the check
// before submission. A document is a list of parts: octets in hexadecimal, or the number of zero octets.
const rules = {published: 9, 'without-cms': 4, input: 27, plain: 23, digest: 41, form: 20, 'content-type': 16, 'message-digest': 22, 'signing-time': 26, other: 3, order: 20, callers: 19};
const bytes = parts => Buffer.concat(parts.map(p => typeof p === 'number' ? Buffer.alloc(p) : Buffer.from(p, 'hex')));

// Runs a case by its call. docs has the earlier corpora: result, poll, submission, service and certKey.
export function cmsInputCalls(doc, docs) {
  const named = (d, id) => structuredClone(d.cases.find(c => c.id === id));
  const {build} = replayRecords({now: docs.submission.now, cases: []}, docs.submission.records, docs.result, docs.service, docs.certKey);
  // The input of the accepted result for the parameter set, with the document and cms of the case, the external mu of that document as its hash, and
  // the published signature.
  const input = c => {
    const {held, signRequest} = named(docs.result, 'accepted-' + c.set), document = bytes(c.document);
    held.response.cert.certificates = held.response.cert.certificates.map(x => docs.certKey.certificates[x.certificate].der);
    const {publicKey} = certifiedKey(Buffer.from(held.response.cert.certificates[0], 'base64'));
    const hash = externalMu(publicKey, c.wrong === 'hash' ? Buffer.concat([document, Buffer.alloc(1)]) : document, Buffer.alloc(0)).toString('base64');
    Object.assign(held, {document: document.toString('base64'), credentialID: 'credential-01', now: c.now ?? held.now}, Object.hasOwn(c, 'cms') ? {cms: c.cms} : {});
    Object.assign(signRequest, {hashes: [hash], credentialID: 'credential-01'}, c.wrong === 'algorithm' ? {signAlgo: '2.16.840.1.101.3.4.3.18'} : {});
    return {held, signRequest, signResponse: {signatures: [doc.examples[c.set].signature]}};
  };
  const submission = name => c => {
    const record = seal({...build(name), cms: c.cms}, c.expect === 'submittable'), {now} = docs.submission;
    assert.equal(bytes(c.document).toString('base64'), record.document, c.id);
    const got = checkSubmission(record, now);
    assert.equal(got.step, got.result === 'submittable' ? undefined : 'sign-request', c.id);
    // Each check alone on the same record: those before the step pass, and the step gives the same result.
    for (const [step, [pass, check]] of alone(record, now)) {
      assert.equal(check().result, step === got.step ? got.result : pass, `${c.id} alone: ${step}`);
      if (step === got.step) break;
    }
    return got;
  };
  return {
    'sign-request': c => {const x = input(c); return checkSignRequest(x.held, x.signRequest);},
    result: c => {const x = input(c); return acceptResult(x.held, x.signRequest, x.signResponse);},
    signhash: c => {const x = input(c); return acceptSignHash(x.held, x.signRequest, {status: 200, body: x.signResponse});},
    poll: c => {
      const x = input(c), {request, heldResponseID, poll} = named(docs.poll, 'accepted-server-id-ml-dsa-44');
      return acceptPoll({...x.held, responseID: heldResponseID}, {...x.signRequest, ...request}, {...poll, body: x.signResponse});
    },
    'submission-explicit': submission('explicit'),
    'submission-token': submission('token')
  };
}

export function replayCmsInputCases(doc, docs) {
  const ids = new Set(), inputs = new Set(), run = cmsInputCalls(doc, docs);
  // The published signature verifies over the attributes with the tag SET OF, and not with the tag [0], over the content or over the digest.
  for (const [name, x] of Object.entries(doc.examples)) {
    const {publicKey, algo} = certifiedKey(Buffer.from(docs.certKey.certificates['rfc9881-c3-' + name].der, 'base64')), signature = Buffer.from(x.signature, 'base64');
    const attributes = Buffer.from(x.attributes, 'hex'), tagged = Buffer.concat([Buffer.from([0xa0]), attributes.subarray(1)]);
    for (const [message, good] of [[attributes, true], [tagged, false], [Buffer.from(x.content), false], [attributes.subarray(-64), false]]) {
      assert.equal(verifyPure(parameterSets.get(algo), publicKey, message, signature), good, name);
    }
  }
  for (const c of doc.cases) {
    assert(!ids.has(c.id) && Object.hasOwn(rules, c.rule) && Object.hasOwn(run, c.call), c.id);
    ids.add(c.id);
    const {id, rule, expect, ...rest} = c, key = JSON.stringify(rest);
    assert(!inputs.has(key), id + ' has the input of another case');
    inputs.add(key);
    assert.equal(run[c.call](c).result, expect, `${id} (${rule})`);
  }
  for (const [rule, n] of Object.entries(rules)) assert.equal(doc.cases.filter(c => c.rule === rule).length, n, rule);
  for (const call of Object.keys(run)) assert(doc.cases.some(c => c.call === call), call);
  return ids.size;
}
