import assert from 'node:assert/strict';
import {createPrivateKey, createPublicKey} from 'node:crypto';
import {parameterSets} from './mu.mjs';
import {Malformed, tlv, certifiedKey} from './certkey.mjs';
import {attributes, dotted} from './der.mjs';

// The service binds an imported ML-DSA private key to a credential only when it is the certified key of the
// credential's certificate. The checks run in this order:
//   1. structure  RFC 5958 OneAsymmetricKey: v1 without publicKey, v2 with publicKey [1]; one ML-DSA OID of
//                 RFC 9881 section 2 with absent parameters; the RFC 9881 section 6 privateKey CHOICE and sizes.
//                 The key is read as DER, a rule of this profile: RFC 5958 section 2 asks receivers for BER too.
//                 The form of attributes [0] is checked and what they say is not read.
//   2. import     node:crypto imports the whole privateKey. For a both key that import is the RFC 9881 section 8.2
//                 seed consistency check; measured on Node 24.15.0 (OpenSSL 3.5.5) and 24.22.3 (OpenSSL 3.5.9).
//                 For an expandedKey alone the import computes t from rho, s1 and s2 and refuses a t0 or tr that differs.
//                 A changed K in an expandedKey is not found: K does not enter the public key.
//   3. publicKey  a present publicKey equals the key derived on import.
//   4. identity   the parameter set and derived public key equal the certified key read by certifiedKey, whose
//                 result passes through.
const setByOidDer = new Map([...parameterSets].map(([oid, set]) => [set.oidDer, {oid, ...set}]));
const expandedSize = {'ML-DSA-44': 2560, 'ML-DSA-65': 4032, 'ML-DSA-87': 4896};
const need = (condition, why) => {if (!condition) throw new Malformed(why);};

function kids(buf, node) {
  const out = [];
  for (let off = node.start; off < node.end;) {
    const child = tlv(buf, off, node.end);
    out.push(child);
    off = child.next;
  }
  return out;
}
const bytes = (buf, node) => buf.subarray(node.start, node.end);

function parse(der) {
  const top = tlv(der, 0, der.length);
  need(top.tag === 0x30 && top.next === der.length, 'trailing bytes');
  const [version, alg, priv, ...rest] = kids(der, top);
  need(version?.tag === 0x02 && version.end - version.start === 1 && alg?.tag === 0x30 && priv?.tag === 0x04, 'fields');
  const v = der[version.start];
  need(v === 0 || v === 1, 'version');
  let i = 0;
  if (rest[i]?.tag === 0xa0) attributes(der, rest[i++]);
  const publicKey = rest[i]?.tag === 0x81 ? rest[i++] : null;
  need(i === rest.length, 'fields');
  need((v === 1) === (publicKey !== null), 'version and publicKey');
  const [oid, ...params] = kids(der, alg);
  need(oid?.tag === 0x06 && params.length <= 1, 'algorithm');
  dotted(der.subarray(oid.start, oid.end));
  return {oidDer: bytes(der, oid).toString('hex'), parametersPresent: params.length === 1, privateKey: bytes(der, priv),
    publicKey: publicKey && bytes(der, publicKey)};
}

// The privateKey CHOICE: seed [0] of 32 bytes, expandedKey, or both as a SEQUENCE of seed and expandedKey.
function choice(pk, set) {
  const node = tlv(pk, 0, pk.length);
  need(node.next === pk.length, 'privateKey');
  const exp = expandedSize[set.name];
  if (node.tag === 0x80) return {form: 'seed', sizes: node.end - node.start === 32};
  if (node.tag === 0x04) return {form: 'expandedKey', sizes: node.end - node.start === exp};
  need(node.tag === 0x30, 'privateKey choice');
  const parts = kids(pk, node);
  need(parts.length === 2 && parts.every(p => p.tag === 0x04), 'both');
  return {form: 'both', sizes: parts[0].end - parts[0].start === 32 && parts[1].end - parts[1].start === exp};
}

// A version 1 OneAsymmetricKey with only the algorithm and the privateKey, for node:crypto.
function importable(set, privateKey) {
  const len = n => n < 0x80 ? [n] : n < 0x100 ? [0x81, n] : [0x82, n >> 8, n & 0xff];
  const tl = (tag, body) => Buffer.concat([Buffer.from([tag, ...len(body.length)]), body]);
  return tl(0x30, Buffer.concat([Buffer.from('020100', 'hex'), tl(0x30, tl(0x06, Buffer.from(set.oidDer, 'hex'))),
    tl(0x04, privateKey)]));
}

export function bindPrivateKey(keyDer, certificateDer, settings = {}) {
  let key, form;
  try {
    key = parse(keyDer);
  } catch (e) {
    if (e instanceof Malformed) return {result: 'malformed-key'};
    throw e;
  }
  const set = setByOidDer.get(key.oidDer);
  if (!set) return {result: 'not-ml-dsa'};
  if (key.parametersPresent) return {result: 'private-key-parameters-present'};
  try {
    form = choice(key.privateKey, set);
  } catch (e) {
    if (e instanceof Malformed) return {result: 'malformed-key'};
    throw e;
  }
  if (!form.sizes) return {result: 'private-key-length'};
  let derived;
  try {
    const imported = createPrivateKey({key: importable(set, key.privateKey), format: 'der', type: 'pkcs8'});
    derived = Buffer.from(createPublicKey(imported).export({format: 'jwk'}).pub, 'base64url');
  } catch {
    return {result: 'inconsistent-key'};
  }
  assert.equal(derived.length, set.publicKey);
  if (key.publicKey && !(key.publicKey[0] === 0 && key.publicKey.subarray(1).equals(derived))) return {result: 'public-key-mismatch'};
  const certified = certifiedKey(certificateDer, settings);
  if (certified.result !== 'certified') return {result: certified.result};
  if (certified.algo !== set.oid || !certified.publicKey.equals(derived)) return {result: 'key-identity-mismatch'};
  return {result: 'bound', algo: set.oid, form: form.form, publicKey: derived};
}

const results = ['bound', 'malformed-key', 'not-ml-dsa', 'private-key-parameters-present', 'private-key-length',
  'inconsistent-key', 'public-key-mismatch', 'key-identity-mismatch'];

// Keys are the published RFC 9881 Appendix C test keys and variants of them; certificates are named by id from
// cert-key-cases.json.
export function replayPrivateKeyCases(doc, certKeyDoc) {
  const bases = new Map(Object.entries(doc.keys).map(([id, k]) => [id, Buffer.from(k.der, 'base64')]));
  for (const [id, der] of bases) assert.equal(der.toString('base64'), doc.keys[id].der, id);
  const certificate = ref => Buffer.from(ref.certificate ? certKeyDoc.certificates[ref.certificate].der
    : certKeyDoc.cases.find(c => c.id === ref.case && c.actor === 'client').certificate, 'base64');
  const passThrough = new Set(certKeyDoc.cases.filter(c => c.actor === 'client').map(c => c.expect));
  const ids = new Set();
  for (const c of doc.cases) {
    assert(!ids.has(c.id) && c.actor === 'service', c.id);
    ids.add(c.id);
    const der = Buffer.from(c.key, 'base64');
    assert.equal(der.toString('base64'), c.key, c.id);
    const base = bases.get(c.base);
    assert(base, c.id);
    if (c.changed === null) assert(der.equals(base), c.id);
    else assert(!der.equals(base) && typeof c.changed === 'string', c.id);
    assert(results.includes(c.expect) || (passThrough.has(c.expect) && c.expect !== 'certified'), c.id);
    const got = bindPrivateKey(der, certificate(c.certificate));
    assert.equal(got.result, c.expect, c.id);
    assert.equal(c.expect === 'bound', c.bound !== undefined, c.id);
    if (c.expect === 'bound') {
      const cert = certifiedKey(certificate(c.certificate));
      assert(got.publicKey.equals(cert.publicKey) && got.algo === cert.algo && got.algo === c.bound.algo && got.form === c.bound.form, c.id);
    }
  }
  for (const r of results) assert(doc.cases.some(c => c.expect === r), r);
  assert(doc.cases.some(c => !results.includes(c.expect)), 'pass-through');
  return doc.cases.length;
}

// Replays expanded-key-cases.json: one changed bit of an expandedKey that binds without the change.
export function replayExpandedKeyCases(doc, keyDoc, certKeyDoc) {
  const parts = {rho: 0, s1: 128, s2: 512}, size = expandedSize['ML-DSA-44'];
  for (const c of doc.cases) {
    const der = Buffer.from(c.key, 'base64'), base = Buffer.from(keyDoc.keys[c.base].der, 'base64'), certificate = Buffer.from(certKeyDoc.certificates[c.certificate].der, 'base64');
    assert.equal(bindPrivateKey(base, certificate).result, 'bound', c.id + ' without the change');
    base[base.length - size + parts[c.changed.split('.').at(-1)] + (c.bit >> 3)] ^= 1 << (c.bit & 7);
    assert(der.equals(base), c.id);
    assert.equal(bindPrivateKey(der, certificate).result, c.expect, c.id);
  }
  assert.deepEqual(doc.cases.map(c => c.changed.split('.').at(-1)), Object.keys(parts), 'parts');
  return doc.cases.length;
}

// Replays private-key-attribute-cases.json. A case names the published key it was made from. The key of the case keeps
// the algorithm and the privateKey of that key, and `without` is the result of the published key with the same
// certificate, so a refusal comes from what follows the privateKey.
export function replayPrivateKeyAttributeCases(doc, keyDoc, certKeyDoc) {
  const afterVersion = der => {
    const top = tlv(der, 0, der.length);
    return der.subarray(tlv(der, top.start, top.end).next, top.end);
  };
  const ids = new Set();
  for (const c of doc.cases) {
    assert(!ids.has(c.id) && c.actor === 'service', c.id);
    ids.add(c.id);
    const der = Buffer.from(c.key, 'base64'), base = Buffer.from(keyDoc.keys[c.base].der, 'base64');
    assert.equal(der.toString('base64'), c.key, c.id);
    const kept = afterVersion(base), now = afterVersion(der);
    assert(now.length > kept.length && now.subarray(0, kept.length).equals(kept), c.id);
    const certificate = Buffer.from(certKeyDoc.certificates[c.certificate].der, 'base64');
    assert.equal(bindPrivateKey(base, certificate).result, c.without, c.id);
    const got = bindPrivateKey(der, certificate);
    assert.equal(got.result, c.expect, c.id);
    if (c.expect === 'bound') assert(got.publicKey.equals(certifiedKey(certificate).publicKey), c.id);
  }
  for (const r of ['bound', 'malformed-key']) assert(doc.cases.some(c => c.expect === r && c.without === 'bound'), r);
  return doc.cases.length;
}
