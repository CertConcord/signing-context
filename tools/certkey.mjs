import assert from 'node:assert/strict';
import {parameterSets} from './mu.mjs';
import {pqClaim} from './pqclaim.mjs';

// The certified identifier and public key of the selected key, read from its certificate under RFC 9881
// sections 2, 4 and 5 and RFC 5280 section 4.2.1.3. Only what those rules need is read.
const mlDsaByOidDer = new Map([...parameterSets].map(([oid, set]) => [set.oidDer, oid]));
const keyUsageOidDer = '551d0f';
const forbiddenBits = [2, 3, 4, 7, 8];       // keyEncipherment, dataEncipherment, keyAgreement, encipherOnly, decipherOnly
const allowedBits = [0, 1, 5, 6];            // digitalSignature, nonRepudiation, keyCertSign, cRLSign
const documentSigningBits = [0, 1];          // digitalSignature, nonRepudiation

export class Malformed extends Error {}
const need = (condition, why) => {if (!condition) throw new Malformed(why);};

// One DER TLV at off within [off, end): low tag numbers only, definite minimal lengths, no overrun.
export function tlv(buf, off, end) {
  need(off + 2 <= end, 'truncated');
  const tag = buf[off];
  need((tag & 0x1f) !== 0x1f, 'high tag number');
  let len = buf[off + 1];
  let hdr = 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    need(n >= 1 && n <= 2 && off + 2 + n <= end, 'length form');
    len = n === 1 ? buf[off + 2] : buf[off + 2] << 8 | buf[off + 3];
    need(len >= (n === 1 ? 0x80 : 0x100), 'non-minimal length');
    hdr += n;
  }
  need(off + hdr + len <= end, 'overrun');
  return {tag, off, start: off + hdr, end: off + hdr + len, next: off + hdr + len};
}

function children(buf, node) {
  const out = [];
  for (let off = node.start; off < node.end;) {
    const child = tlv(buf, off, node.end);
    out.push(child);
    off = child.next;
  }
  return out;
}

export function parseCertificate(der) {
  const top = tlv(der, 0, der.length);
  need(top.tag === 0x30 && top.next === der.length, 'trailing bytes');
  const [tbs, sigAlg, sigValue, ...rest] = children(der, top);
  need(rest.length === 0 && tbs?.tag === 0x30 && sigAlg?.tag === 0x30 && sigValue?.tag === 0x03, 'certificate');
  const t = children(der, tbs);
  let i = t[0]?.tag === 0xa0 ? 1 : 0;
  need(t[i]?.tag === 0x02, 'serial');
  for (let k = 1; k <= 5; k++) need(t[i + k]?.tag === 0x30, 'tbs field');
  const spki = t[i + 5];
  const extensions = t.slice(i + 6).find(x => x.tag === 0xa3);
  const [alg, key, ...spkiRest] = children(der, spki);
  need(spkiRest.length === 0 && alg?.tag === 0x30 && key?.tag === 0x03, 'spki');
  const [oid, ...params] = children(der, alg);
  need(oid?.tag === 0x06 && params.length <= 1, 'algorithm');
  const [sigOid] = children(der, sigAlg);
  need(sigOid?.tag === 0x06, 'signature algorithm');
  const keyUsages = [];
  if (extensions) {
    const [list, ...extRest] = children(der, extensions);
    need(list?.tag === 0x30 && extRest.length === 0, 'extensions');
    for (const ext of children(der, list)) {
      need(ext.tag === 0x30, 'extension');
      const parts = children(der, ext);
      need(parts[0]?.tag === 0x06 && parts.at(-1)?.tag === 0x04, 'extension');
      if (der.subarray(parts[0].start, parts[0].end).toString('hex') !== keyUsageOidDer) continue;
      const value = parts.at(-1);
      const bits = tlv(der, value.start, value.end);
      need(bits.tag === 0x03 && bits.next === value.end, 'keyUsage');
      keyUsages.push(keyUsageBits(der.subarray(bits.start, bits.end)));
    }
  }
  return {
    tbsDer: der.subarray(tbs.off, tbs.end),
    serialNumber: der.subarray(t[i].start, t[i].end),
    algorithm: der.subarray(oid.start, oid.end).toString('hex'),
    parametersPresent: params.length === 1,
    keyBits: der.subarray(key.start, key.end),
    signatureAlgorithm: der.subarray(sigOid.start, sigOid.end).toString('hex'),
    signatureBits: der.subarray(sigValue.start, sigValue.end),
    keyUsages
  };
}
// A DER BIT STRING: an unused-bit count of 0 to 7, 0 when there is no content, and unused bits zero
// (X.690 section 11.2.1).
function keyUsageBits(bits) {
  need(bits.length >= 1, 'bit string');
  const unused = bits[0];
  need(unused <= 7, 'unused bit count');
  need(bits.length > 1 || unused === 0, 'empty bit string');
  need((bits.at(-1) & ((1 << unused) - 1)) === 0 || bits.length === 1, 'unused bits not zero');
  return bits;
}

function bitSet(bits, n) {
  const unused = bits[0];
  if (n >= (bits.length - 1) * 8 - unused) return false;
  return (bits[1 + (n >> 3)] >> (7 - (n & 7)) & 1) === 1;
}

export function certifiedKey(der) {
  let cert;
  try {
    cert = parseCertificate(der);
  } catch (e) {
    if (e instanceof Malformed) return {result: 'malformed-der'};
    throw e;
  }
  if (cert.keyUsages.length > 1) return {result: 'repeated-key-usage'};
  const algo = mlDsaByOidDer.get(cert.algorithm);
  if (!algo) return {result: 'not-ml-dsa'};            // the key bits are never read for another algorithm
  const set = parameterSets.get(algo);
  if (cert.parametersPresent) return {result: 'spki-parameters-present'};
  if (cert.keyBits.length < 1 || cert.keyBits[0] !== 0) return {result: 'spki-unused-bits'};
  const publicKey = cert.keyBits.subarray(1);
  if (publicKey.length !== set.publicKey) return {result: 'public-key-length'};
  if (cert.keyUsages.length === 1) {
    const bits = cert.keyUsages[0];
    if (forbiddenBits.some(n => bitSet(bits, n))) return {result: 'key-usage-forbidden'};
    if (!allowedBits.some(n => bitSet(bits, n))) return {result: 'key-usage-missing'};
    if (!documentSigningBits.some(n => bitSet(bits, n))) return {result: 'not-document-signing'};
  }
  return {result: 'certified', algo, publicKey, cert};
}

// The verifier: the certificate's own signature over its TBSCertificate stands in for a document
// signature here. No CSC service returned it.
export function verifierOutcome(c) {
  const key = certifiedKey(Buffer.from(c.certificate, 'base64'));
  if (key.result !== 'certified') return key.result;
  const {cert} = key;
  assert.equal(cert.signatureAlgorithm, cert.algorithm, c.id);
  assert.equal(cert.signatureBits[0], 0, c.id);
  return pqClaim({
    certifiedAlgo: key.algo, reportedAlgo: c.reportedAlgo,
    publicKey: key.publicKey.toString('base64'), signature: cert.signatureBits.subarray(1).toString('base64'),
    message: cert.tbsDer.toString('base64'), context: ''
  });
}

const clientResults = new Set(['certified', 'malformed-der', 'repeated-key-usage', 'not-ml-dsa',
  'spki-parameters-present', 'spki-unused-bits', 'public-key-length', 'key-usage-forbidden',
  'key-usage-missing', 'not-document-signing']);
const verifierResults = new Set(['claim-allowed', 'identifier-mismatch', 'not-ml-dsa', 'signature-invalid']);

export function replayCertKeyCases(doc) {
  const bases = new Map(Object.entries(doc.certificates).map(([id, c]) => [id, Buffer.from(c.der, 'base64')]));
  for (const [id, der] of bases) {
    assert.equal(der.toString('base64'), doc.certificates[id].der, id);
    assert.equal(certifiedKey(der).result, 'certified', id);
  }
  const ids = new Set();
  for (const c of doc.cases) {
    assert(!ids.has(c.id), c.id);
    ids.add(c.id);
    const der = Buffer.from(c.certificate, 'base64');
    assert.equal(der.toString('base64'), c.certificate, c.id);
    const base = bases.get(c.base);
    assert(base, c.id);
    // Each changed certificate differs from its RFC 9881 base in the named part only.
    if (c.changed === null) assert(der.equals(base), c.id);
    else assert(!der.equals(base) && typeof c.changed === 'string', c.id);
    if (c.changed === 'trailing-byte') assert(der.subarray(0, base.length).equals(base) && der.length === base.length + 1, c.id);
    if (c.actor === 'client') {
      assert(clientResults.has(c.expect), c.id);
      assert.equal(certifiedKey(der).result, c.expect, c.id);
    } else {
      assert(c.actor === 'verifier' && verifierResults.has(c.expect) && c.statement === 'post-quantum', c.id);
      assert.equal(verifierOutcome(c), c.expect, c.id);
    }
  }
  for (const expect of [...clientResults].filter(r => r !== 'not-ml-dsa')) {
    assert(doc.cases.some(c => c.actor === 'client' && c.expect === expect), expect);
  }
  for (const expect of verifierResults) assert(doc.cases.some(c => c.actor === 'verifier' && c.expect === expect), expect);
  return doc.cases.length;
}
