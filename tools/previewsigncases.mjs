import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {cborItem} from './cbor.mjs';
import {Malformed} from './der.mjs';
import {parameterSets, verifyPure} from './mu.mjs';
import {checkSignature, ML_DSA, readSigningKey} from './previewsign.mjs';

const RESULTS = ['signing-key-input-invalid', 'attestation-object-over-limit', 'attestation-object-malformed', 'authenticator-data-malformed', 'rp-id-mismatch',
  'authenticator-data-flags-missing', 'sign-count-not-zero', 'signing-flags-invalid', 'signing-key-malformed', 'signing-algorithm-unsupported', 'signing-algorithm-not-requested',
  'signing-algorithm-mismatch', 'signing-key-read', 'stored-key-invalid', 'sign-request-invalid', 'additional-arguments-not-allowed', 'key-handle-mismatch',
  'signature-malformed', 'signature-valid', 'signature-invalid'];

export function replayPreviewSignCases(doc) {
  const ids = new Set(), inputs = new Set(), seen = new Set();
  for (const c of doc.cases) {
    const {id, expect, ...input} = c, key = JSON.stringify(input);
    assert(!ids.has(id) && !inputs.has(key), id);
    ids.add(id);
    inputs.add(key);
    const got = c.check === 'key' ? readSigningKey(c.expected, c.generated) : checkSignature(c.stored, c.request, c.signature);
    assert.deepEqual(got, expect, id);
    seen.add(got.result);
  }
  assert.deepEqual([...seen].sort(), [...RESULTS].sort(), 'each result has a vector');
  // What the refused signatures are signatures of, so that other octets of the same length cannot stand in for them.
  const byId = id => doc.cases.find(c => c.id === id), octets = s => Buffer.from(s, 'base64');
  const good = byId('signature-ml-dsa-44'), tbs = octets(good.request.tbs), set = parameterSets.get(ML_DSA.get(-48)), key = octets(good.stored.publicKey);
  const signs = (id, message, context) => assert(verifyPure(set, key, message, octets(byId(id).signature), context), id);
  signs('signature-over-other-octets', Buffer.concat([tbs, Buffer.alloc(1)]));
  signs('signature-over-the-digest-of-tbs', createHash('sha256').update(tbs).digest());
  signs('signature-with-a-context', tbs, Buffer.from('x'));
  signs('signature-of-another-key-of-the-set', tbs);
  assert.equal(readSigningKey(null, byId('key-ml-dsa-44').generated).result, 'signing-key-input-invalid');
  // Values that JSON cannot write.
  for (const value of [undefined, null, 1]) {
    assert.equal(readSigningKey(value, value).result, 'signing-key-input-invalid');
    assert.equal(checkSignature(value, value, value).result, 'stored-key-invalid');
  }
  for (const value of [undefined, null, 1]) assert.equal(readSigningKey({rpId: 'rp.example', algorithms: [-48]}, value).result, 'signing-key-input-invalid');
  // What the CBOR reader gives, and the edges of the integers and of the nesting.
  const read = hex => cborItem(Buffer.from(hex, 'hex'), 0).value;
  assert.deepEqual([read('17'), read('1818'), read('190100'), read('1a00010000'), read('1b0000000100000000'), read('20'), read('3818')], [23, 24, 256, 65536, 4294967296, -1, -25]);
  assert.deepEqual(read('83f4f5f6'), [false, true, null]);
  assert.equal(read('1b001fffffffffffff'), Number.MAX_SAFE_INTEGER);
  assert.equal(read('3b001ffffffffffffe'), -Number.MAX_SAFE_INTEGER);
  assert.doesNotThrow(() => read('8181818181818100'));
  for (const hex of ['', '18', '1817', '1900ff', '1a0000ffff', '1b00000000ffffffff', '1b0020000000000000', '3b001fffffffffffff', '818181818181818100', '4261', 'a200000000', 'e0', 'f3', 'f820', 'd400', 'd500', 'd600']) {
    assert.throws(() => read(hex), Malformed, hex);
  }
  return ids.size;
}
