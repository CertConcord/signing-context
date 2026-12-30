import assert from 'node:assert/strict';
import {certifiedKey} from './certkey.mjs';
import {parameterSets, verifyPure} from './mu.mjs';
import {signedDataCall} from './signeddatacases.mjs';
import {signerInfoCall} from './signerinfocases.mjs';

// returned-signature-cases.json: each case uses a container from the earlier corpus for its check, with an optional change of source.
// The sources other and invalid use the original's input with another signature. The third argument is left out, names one of the
// signatures, or is given as a value. Full results include the comparison report only when the check is consistent.
const counts = {'signer-info': 23, 'signed-data': 24};

export function replayReturnedSignatureCases(doc, signedData, docs) {
  const {signerInfo} = docs, original = signerInfo.sources[doc.source], before = Buffer.from(original.signature, 'base64');
  const other = Buffer.from(doc.otherSignature, 'base64'), invalid = Buffer.from(before);
  invalid[0] ^= 1;
  const {publicKey, algo} = certifiedKey(Buffer.from(docs.certKey.certificates['rfc9881-c3-' + original.set].der, 'base64'));
  const verifies = signature => verifyPure(parameterSets.get(algo), publicKey, Buffer.from(original.document, 'hex'), signature);
  assert.equal(other.toString('base64'), doc.otherSignature);
  assert(verifies(before) && verifies(other) && !before.equals(other), 'two distinct signatures verify over the same document with the same key');
  assert(!verifies(invalid), 'the changed signature does not verify');
  const signatures = {original: original.signature, other: doc.otherSignature, invalid: invalid.toString('base64')};
  const withSignatures = {...signerInfo, sources: {...signerInfo.sources,
    other: {...original, signature: signatures.other}, invalid: {...original, signature: signatures.invalid}}};
  const bases = {'signer-info': signerInfo.cases, 'signed-data': signedData.cases};
  const calls = {'signer-info': signerInfoCall(withSignatures, docs), 'signed-data': signedDataCall(signedData, {...docs, signerInfo: withSignatures})};
  const ids = new Set(), inputs = new Set();
  for (const c of doc.cases) {
    const {id, expect, ...input} = c, {check, base, source, returned} = input, key = JSON.stringify(input);
    assert(!ids.has(id) && !inputs.has(key), id);
    ids.add(id);
    inputs.add(key);
    const earlier = bases[check].find(x => x.id === base);
    assert(earlier, id);
    const args = !Object.hasOwn(input, 'returned') ? [] : [typeof returned === 'string' && Object.hasOwn(signatures, returned) ? signatures[returned] : returned];
    assert.deepEqual(calls[check]({...earlier, source: source ?? earlier.source}, ...args), expect, id);
  }
  for (const [check, n] of Object.entries(counts)) {
    assert.equal(doc.cases.filter(c => c.check === check).length, n, check);
    const same = doc.cases.find(c => c.check === check && c.expect.returnedSignature === 'compared');
    assert.deepEqual(calls[check](bases[check].find(x => x.id === same.base), undefined), {result: 'returned-signature-malformed'}, `${check}: explicit undefined`);
  }
  return ids.size;
}
