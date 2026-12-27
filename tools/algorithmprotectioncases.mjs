import assert from 'node:assert/strict';
import {algorithmProtectionResults} from './algorithmprotection.mjs';
import {certifiedKey} from './certkey.mjs';
import {parameterSets, verifyPure} from './mu.mjs';
import {short, signingCertificateCalls} from './signingcertcases.mjs';

// algorithm-protection-cases.json: signed attributes with a CMSAlgorithmProtection attribute under either of its two identifiers, in the calls of
// signingcertcases.mjs. Its list "superseded" names the cases of cms-input-cases.json whose result the rule changes; check.mjs gives them the new one.
const rules = {accepted: 21, both: 10, certificate: 7, digest: 26, form: 62, 'not-run': 2, order: 24, other: 2, outcome: 14, parameters: 16, reader: 26, repeated: 6, signature: 22, submission: 10};
const passing = ['ready', 'accepted', 'submittable'];

export function replayAlgorithmProtectionCases(doc, docs) {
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
    // Every refusal of the attribute has a case that is near to it and passes.
    assert.equal(algorithmProtectionResults.has(expect.result), twin !== undefined, id + ' twin');
    if (twin !== undefined) assert(ids.get(twin)?.call === c.call && passing.includes(ids.get(twin).expect.result), id + ' twin');
  }
  for (const [rule, n] of Object.entries(rules)) assert.equal(doc.cases.filter(c => c.rule === rule).length, n, rule);
  for (const call of Object.keys(run)) assert(doc.cases.some(c => c.call === call), call);
  for (const result of algorithmProtectionResults) assert(doc.cases.some(c => c.expect.result === result), result);
  return doc.cases.length;
}
