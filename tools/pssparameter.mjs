import assert from 'node:assert/strict';
import {selectedKeyEvidencePermits, supportedSigningTuple} from './algorithm.mjs';

// Replays pss-parameter-cases.json: the RSA-PSS parameters of a request, its hash and hash identifier, the deadline of the RSA
// exception, and the comparison with the selected key. "tuple" asks whether the algorithm of the request is supported, "key" whether
// the evidence for the selected key permits it. The evidence, the selection and the deadline are those of cases.json with the
// members of the case in place. No RSA signature is made or verified.
const rules = ['parameters', 'text', 'tuple', 'deadline', 'key'];
const mustRefuse = ['trailer-1-explicit', 'key-params-trailer-1-explicit', 'salt-20-explicit', 'no-hash', 'no-mask', 'deadline-reached'];

export function replayPssParameterCases(doc, mainDoc) {
  const results = new Map(), inputs = new Set();
  const deadline = mainDoc.baseAlgorithmPolicy.rsaExceptionDeadline;
  for (const {id, rule, check, expect, ...input} of doc.cases) {
    assert(!results.has(id) && rules.includes(rule) && typeof expect === 'boolean', id);
    results.set(id, expect);
    const text = JSON.stringify([check, input]);
    assert(!inputs.has(text), `${id} has the input of another case`);
    inputs.add(text);
    if (check === 'tuple') {
      const policy = Object.hasOwn(input, 'policy') ? input.policy ?? undefined : {stateTime: deadline - 1, rsaExceptionDeadline: deadline};
      assert.equal(supportedSigningTuple(input.request, policy), expect, id);
    } else {
      assert.equal(check, 'key', id);
      const evidence = {...mainDoc.baseSelectedKeyEvidence, ...input.evidence};
      for (const m of input.withoutEvidence ?? []) {
        assert(Object.hasOwn(evidence, m), `${id} ${m}`);
        delete evidence[m];
      }
      const request = {credentialID: mainDoc.baseRequest.credentialID, ...input.request};
      assert.equal(selectedKeyEvidencePermits(request, evidence, mainDoc.baseSelection), expect, id);
    }
  }
  for (const r of rules) for (const e of r === 'text' ? [false] : [true, false]) assert(doc.cases.some(c => c.rule === r && c.expect === e), `${r} ${e}`);
  for (const id of mustRefuse) assert.equal(results.get(id), false, id);
  return results.size;
}
