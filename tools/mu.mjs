import assert from 'node:assert/strict';
import {createHash, createPublicKey, verify} from 'node:crypto';
import {supportedSigningTuple} from './algorithm.mjs';

// Pure ML-DSA identifiers of RFC 9881 section 2 with their FIPS 204 public-key and signature sizes.
export const parameterSets = new Map([
  ['2.16.840.1.101.3.4.3.17', {name: 'ML-DSA-44', oidDer: '608648016503040311', publicKey: 1312, signature: 2420}],
  ['2.16.840.1.101.3.4.3.18', {name: 'ML-DSA-65', oidDer: '608648016503040312', publicKey: 1952, signature: 3309}],
  ['2.16.840.1.101.3.4.3.19', {name: 'ML-DSA-87', oidDer: '608648016503040313', publicKey: 2592, signature: 4627}]
]);
const actors = new Set(['client-and-verifier', 'client', 'verifier', 'service']);
const expectations = {
  'client-and-verifier': 'accept', client: new Set(['mu-mismatch', 'context-not-empty']),
  verifier: 'signature-invalid', service: 'unsupported'
};

const bytes = value => {
  assert.equal(typeof value, 'string');
  const b = Buffer.from(value, 'base64');
  assert.equal(b.toString('base64'), value);
  return b;
};
const shake256 = (...parts) => {
  const h = createHash('shake256', {outputLength: 64});
  for (const part of parts) h.update(part);
  return h.digest();
};
const derLength = n => n < 128 ? Buffer.from([n]) : Buffer.from([0x82, n >> 8, n & 0xff]);

// SubjectPublicKeyInfo with absent parameters (RFC 9881 section 2, RFC 9909 section 3).
export function publicKey(set, raw) {
  assert.equal(raw.length, set.publicKey);
  const algorithm = Buffer.from('300b0609' + set.oidDer, 'hex');
  const bitString = Buffer.concat([Buffer.from([0x03]), derLength(raw.length + 1), Buffer.from([0]), raw]);
  const body = Buffer.concat([algorithm, bitString]);
  return createPublicKey({key: Buffer.concat([Buffer.from([0x30]), derLength(body.length), body]), format: 'der', type: 'spki'});
}

// FIPS 204 Algorithm 2 line 10 forms M' = 0 || |ctx| || ctx || M; Algorithm 8 lines 6 and 7 compute
// tr = H(pk, 64) and mu = H(tr || M', 64). RFC 9881 Appendix D uses this mu as the external input.
export function externalMu(rawPublicKey, message, context) {
  assert(context.length <= 255);
  return shake256(shake256(rawPublicKey), Buffer.from([0, context.length]), context, message);
}

// Pure ML-DSA verification with the empty context of the CSC profile, or pure SLH-DSA verification (FIPS 205 Algorithm 24) for an SLH-DSA set.
export function verifyPure(set, rawPublicKey, message, signature, context = Buffer.alloc(0)) {
  if (signature.length !== set.signature) return false;
  return verify(null, message, {key: publicKey(set, rawPublicKey), context}, signature);
}

// The client holds the certificate public key and the document; the service sees only the 64 bytes.
function clientOutcome(c, set, keys) {
  const mu = bytes(c.mu);
  const expected = externalMu(keys[c.key], bytes(c.message), Buffer.alloc(0));
  if (Object.hasOwn(c, 'sourceMu') && !expected.equals(bytes(c.sourceMu))) return 'source-mu-mismatch';
  if (expected.equals(mu)) return 'ok';
  return bytes(c.context).length > 0 ? 'context-not-empty' : 'mu-mismatch';
}
const serviceOutcome = c => supportedSigningTuple({hashes: [c.mu], signAlgo: c.signAlgo}, {}) ? 'ok' : 'unsupported';
const verifierOutcome = (c, set, keys) =>
  verifyPure(set, keys[c.key], bytes(c.message), bytes(c.signature)) ? 'accept' : 'signature-invalid';

export function outcome(c, keys) {
  const set = parameterSets.get(c.signAlgo);
  if (c.actor === 'service') return serviceOutcome(c);
  if (c.actor === 'verifier') return verifierOutcome(c, set, keys);
  const client = clientOutcome(c, set, keys);
  if (c.actor === 'client' || client !== 'ok') return client;
  if (serviceOutcome(c) !== 'ok') return 'unsupported';
  return verifierOutcome(c, set, keys);
}

// Each negative must be what it claims to be, or a broken check could pass it for the wrong reason.
function provenance(c, set, keys) {
  if (c.expect === 'signature-invalid') {
    assert.equal(clientOutcome(c, set, keys), 'ok', c.id);
    assert(verifyPure(set, keys[c.key], bytes(c.mu), bytes(c.signature)), c.id);
  } else if (c.expect === 'mu-mismatch') {
    assert.notEqual(c.muKey, c.key, c.id);
    assert(externalMu(keys[c.muKey], bytes(c.message), Buffer.alloc(0)).equals(bytes(c.mu)), c.id);
  } else if (c.expect === 'context-not-empty') {
    const context = bytes(c.context);
    assert(context.length > 0 && externalMu(keys[c.key], bytes(c.message), context).equals(bytes(c.mu)), c.id);
    assert(verifyPure(set, keys[c.key], bytes(c.message), bytes(c.signature), context), c.id);
    assert(!verifyPure(set, keys[c.key], bytes(c.message), bytes(c.signature)), c.id);
  } else if (c.expect === 'unsupported') {
    assert.notEqual(bytes(c.mu).length, 64, c.id);
  }
}

const flip = value => {const b = bytes(value); b[b.length - 1] ^= 1; return b.toString('base64');};

export function replayMuCases(doc) {
  assert(doc.upstream?.acvp?.files?.length > 0 && doc.upstream?.wycheproof?.files?.length > 0);
  for (const f of [...doc.upstream.acvp.files, ...doc.upstream.wycheproof.files]) {
    assert(/^[a-f0-9]{40}$/.test(f.commit) && /^[a-f0-9]{40}$/.test(f.gitBlobSha1) && /^[a-f0-9]{64}$/.test(f.sha256));
  }
  const keys = {};
  for (const [id, k] of Object.entries(doc.keys)) keys[id] = bytes(k.publicKey);
  const ids = new Set();
  const counts = new Map();
  for (const c of doc.cases) {
    assert(!ids.has(c.id), c.id);
    ids.add(c.id);
    const set = parameterSets.get(c.signAlgo);
    assert(set && actors.has(c.actor) && Object.hasOwn(keys, c.key), c.id);
    assert.equal(doc.keys[c.key].parameterSet, set.name, c.id);
    const allowed = expectations[c.actor];
    assert(allowed instanceof Set ? allowed.has(c.expect) : allowed === c.expect, c.id);
    provenance(c, set, keys);
    assert.equal(outcome(c, keys), c.expect, c.id);
    counts.set(set.name + ' ' + c.expect, (counts.get(set.name + ' ' + c.expect) ?? 0) + 1);
    if (c.expect === 'accept') {
      for (const field of ['mu', 'message', 'signature', 'sourceMu']) {
        if (!Object.hasOwn(c, field)) continue;
        assert.notEqual(outcome({...c, [field]: flip(c[field])}, keys), 'accept', c.id + ' ' + field);
      }
    }
  }
  for (const set of parameterSets.values()) {
    for (const [expect, n] of [['accept', 3], ['signature-invalid', 1], ['mu-mismatch', 1], ['context-not-empty', 1], ['unsupported', 2]]) {
      assert.equal(counts.get(set.name + ' ' + expect), n, set.name + ' ' + expect);
    }
  }
  for (const set of parameterSets.values()) {
    assert.equal(doc.cases.filter(c => c.expect === 'accept' && Object.hasOwn(c, 'sourceMu') &&
      parameterSets.get(c.signAlgo) === set).length, 1, set.name + ' given mu');
  }
  return doc.cases.length;
}
