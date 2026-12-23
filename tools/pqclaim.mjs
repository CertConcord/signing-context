import assert from 'node:assert/strict';
import {parameterSets, verifyPure} from './mu.mjs';

const results = new Set(['claim-allowed', 'not-ml-dsa', 'identifier-mismatch', 'public-key-length',
  'signature-length', 'signature-invalid']);
const bytes = value => {
  assert.equal(typeof value, 'string');
  const b = Buffer.from(value, 'base64');
  assert.equal(b.toString('base64'), value);
  return b;
};

// The verifier of a returned CSC result. A post-quantum statement rests only on a pure ML-DSA signature
// verified with the empty context under the identifier certified for the selected key (RFC 9881 section 2),
// after the public-key and signature sizes of FIPS 204 section 3.6.2 are checked.
export function pqClaim(c) {
  const set = parameterSets.get(c.certifiedAlgo);
  if (!set) return 'not-ml-dsa';
  if (c.reportedAlgo !== c.certifiedAlgo) return 'identifier-mismatch';
  const publicKey = bytes(c.publicKey);
  const signature = bytes(c.signature);
  if (publicKey.length !== set.publicKey) return 'public-key-length';
  if (signature.length !== set.signature) return 'signature-length';
  return verifyPure(set, publicKey, bytes(c.message), signature) ? 'claim-allowed' : 'signature-invalid';
}

// Each case must be what it says it is, or a broken verifier could refuse it for another reason.
function provenance(c) {
  const set = parameterSets.get(c.certifiedAlgo);
  if (c.expect === 'not-ml-dsa') {
    assert(!set && !Object.hasOwn(c, 'signature'), c.id);
    return;
  }
  assert(set, c.id);
  const context = bytes(c.context);
  if (c.source?.source === 'wycheproof') {
    const genuine = c.expect === 'claim-allowed' || c.expect === 'identifier-mismatch' || context.length > 0;
    assert.equal(c.source.result, genuine ? 'valid' : 'invalid', c.id);
  }
  if (c.expect === 'identifier-mismatch') {
    assert(parameterSets.has(c.reportedAlgo), c.id);
    assert.equal(pqClaim({...c, reportedAlgo: c.certifiedAlgo}), 'claim-allowed', c.id);
  } else if (c.expect === 'public-key-length') {
    assert.notEqual(bytes(c.publicKey).length, set.publicKey, c.id);
  } else if (c.expect === 'signature-length') {
    assert.notEqual(bytes(c.signature).length, set.signature, c.id);
  } else if (c.expect === 'signature-invalid') {
    if (context.length > 0) {
      assert(verifyPure(set, bytes(c.publicKey), bytes(c.message), bytes(c.signature), context), c.id);
    } else if (Object.hasOwn(c, 'signedBytes')) {
      assert(verifyPure(set, bytes(c.publicKey), bytes(c.signedBytes), bytes(c.signature)), c.id);
    } else {
      assert.equal(c.source?.source, 'wycheproof', c.id);
    }
  }
}

export function replayPqClaimCases(doc) {
  for (const f of doc.upstream.wycheproof.files) {
    assert(/^[a-f0-9]{40}$/.test(f.commit) && /^[a-f0-9]{40}$/.test(f.gitBlobSha1) && /^[a-f0-9]{64}$/.test(f.sha256));
  }
  const ids = new Set();
  for (const c of doc.cases) {
    assert(!ids.has(c.id), c.id);
    ids.add(c.id);
    assert(results.has(c.expect) && c.statement === 'post-quantum', c.id);
    provenance(c);
    let got;
    try {
      got = pqClaim(c);
    } catch (e) {
      throw new Error(`${c.id}: ${e.message}`);
    }
    assert.equal(got, c.expect, c.id);
  }
  for (const [algo, set] of parameterSets) {
    const mine = doc.cases.filter(c => c.certifiedAlgo === algo);
    for (const expect of ['claim-allowed', 'identifier-mismatch', 'public-key-length', 'signature-length', 'signature-invalid']) {
      assert(mine.some(c => c.expect === expect), set.name + ' ' + expect);
    }
    assert(mine.some(c => c.expect === 'signature-invalid' && bytes(c.context).length > 0), set.name + ' context');
    assert(mine.some(c => c.expect === 'signature-invalid' && Object.hasOwn(c, 'signedBytes')), set.name + ' mu as message');
  }
  assert(doc.cases.some(c => c.expect === 'not-ml-dsa'));
  return doc.cases.length;
}
