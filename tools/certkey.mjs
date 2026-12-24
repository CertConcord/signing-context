import assert from 'node:assert/strict';
import {parameterSets} from './mu.mjs';
import {pqClaim} from './pqclaim.mjs';
import {AKI, BASIC_CONSTRAINTS, EXT_KEY_USAGE, KEY_USAGE, SKI, SUBJECT_ALT_NAME, authorityKeyIdValue,
  basicConstraintsValue, generalNamesValue, keyUsageValue, readExtensions, subjectKeyIdValue} from './extensions.mjs';

// The certified identifier and public key of the selected key, read from its certificate under RFC 9881
// sections 2, 4 and 5 and RFC 5280 sections 4.2.1.3 and 4.2.1.12. Only what those rules need is read.
// The results come in this order: malformed-der (the whole certificate, including each Extension, the keyUsage and
// extendedKeyUsage values, and the value of a critical basicConstraints, authorityKeyIdentifier,
// subjectKeyIdentifier or subjectAltName), repeated-key-usage, repeated-extended-key-usage, repeated-extension, the
// SPKI results, the keyUsage results, unsupported-critical-extension, then eku-not-document-signing.
// RFC 5280 section 4.2 refuses a critical extension that is not recognized or cannot be processed. Recognized here:
// keyUsage and extendedKeyUsage (processed), basicConstraints (read; no rule for the signing certificate), the key
// identifiers (read), and subjectAltName (its GeneralNames are read but not compared: this component binds no
// identity, and the application processes the names). Their structure is checked only when they are critical, so a
// non-critical one keeps its result. certificatePolicies, nameConstraints, policyConstraints, inhibitAnyPolicy and
// every other extension are not processed, so they are refused when critical; this is not a full path validator. With the extended key usage extension present the certificate is used only for a listed
// purpose (RFC 5280 section 4.2.1.12), consistent with keyUsage too. purpose names the first of these that applies:
// documentSigning (RFC 9336), permitted (a purpose in the caller list, as in RFC 9336 section 4), anyExtendedKeyUsage,
// emailProtection, codeSigning (only with digitalSignature or no keyUsage, since RFC 5280 names digitalSignature for
// it), or unrestricted when the extension is absent; with none of them the result is eku-not-document-signing. The
// caller list is a client or verifier setting (settings.permittedPurposes, dotted OIDs) and never comes from the
// service. RFC 5280 has no rule on the extension in CA certificates; some verifiers apply one, so an accepted
// certificate can still be refused by them.
const mlDsaByOidDer = new Map([...parameterSets].map(([oid, set]) => [set.oidDer, oid]));
const forbiddenBits = [2, 3, 4, 7, 8];       // keyEncipherment, dataEncipherment, keyAgreement, encipherOnly, decipherOnly
const allowedBits = [0, 1, 5, 6];            // digitalSignature, nonRepudiation, keyCertSign, cRLSign
const documentSigningBits = [0, 1];          // digitalSignature, nonRepudiation
const DOCUMENT_SIGNING = '1.3.6.1.5.5.7.3.36', ANY = '2.5.29.37.0', EMAIL = '1.3.6.1.5.5.7.3.4', CODE = '1.3.6.1.5.5.7.3.3';

import {Malformed, tlv, walkCertificate} from './der.mjs';
export {Malformed, tlv};
const need = (condition, why) => {if (!condition) throw new Malformed(why);};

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
  walkCertificate(der);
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
  const keyUsages = [], extendedKeyUsages = [], others = [];
  if (extensions) {
    const [list, ...extRest] = children(der, extensions);
    need(list?.tag === 0x30 && extRest.length === 0, 'extensions');
    for (const {id, critical, value} of readExtensions(der, list)) {
      if (id === EXT_KEY_USAGE) extendedKeyUsages.push(purposes(der, value));
      else if (id === KEY_USAGE) keyUsages.push(keyUsageValue(der, value));
      else {
        if (critical && id in readers) readers[id](der, value);
        others.push({id, critical});
      }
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
    keyUsages,
    extendedKeyUsages,
    others
  };
}
const readers = {[BASIC_CONSTRAINTS]: basicConstraintsValue, [AKI]: authorityKeyIdValue, [SKI]: subjectKeyIdValue,
  [SUBJECT_ALT_NAME]: generalNamesValue};
// ExtKeyUsageSyntax ::= SEQUENCE SIZE (1..MAX) OF KeyPurposeId, each a DER OBJECT IDENTIFIER: at least one content
// byte, no subidentifier that starts with 0x80, and a last byte that ends a subidentifier (X.690 section 8.19).
function purposes(der, value) {
  const seq = tlv(der, value.start, value.end);
  need(seq.tag === 0x30 && seq.next === value.end, 'extendedKeyUsage');
  const list = children(der, seq);
  need(list.length >= 1, 'empty extendedKeyUsage');
  return list.map(oid => {
    need(oid.tag === 0x06, 'KeyPurposeId');
    return dotted(der.subarray(oid.start, oid.end));
  });
}
function dotted(bytes) {
  need(bytes.length >= 1 && (bytes.at(-1) & 0x80) === 0, 'object identifier');
  const arcs = [];
  let v = 0n, first = true;
  for (let k = 0; k < bytes.length; k++) {
    if (v === 0n) need(bytes[k] !== 0x80, 'object identifier');
    v = v << 7n | BigInt(bytes[k] & 0x7f);
    if (bytes[k] & 0x80) continue;
    if (first) arcs.push(v < 80n ? v / 40n : 2n, v < 80n ? v % 40n : v - 80n);
    else arcs.push(v);
    first = false;
    v = 0n;
  }
  return arcs.join('.');
}
function bitSet(bits, n) {
  const unused = bits[0];
  if (n >= (bits.length - 1) * 8 - unused) return false;
  return (bits[1 + (n >> 3)] >> (7 - (n & 7)) & 1) === 1;
}

// The purpose of an extendedKeyUsage list, or null when none applies.
function purposeOf(list, keyUsage, permitted) {
  if (list.includes(DOCUMENT_SIGNING)) return 'documentSigning';
  if (permitted.some(p => list.includes(p))) return 'permitted';
  if (list.includes(ANY)) return 'anyExtendedKeyUsage';
  if (list.includes(EMAIL)) return 'emailProtection';
  if (list.includes(CODE) && (keyUsage === undefined || bitSet(keyUsage, 0))) return 'codeSigning';
  return null;
}

export function certifiedKey(der, settings = {}) {
  const permitted = settings.permittedPurposes ?? [];
  assert(Array.isArray(permitted) && permitted.every(p => typeof p === 'string' && /^[0-2](\.(0|[1-9]\d*))+$/.test(p)), 'settings');
  let cert;
  try {
    cert = parseCertificate(der);
  } catch (e) {
    if (e instanceof Malformed) return {result: 'malformed-der'};
    throw e;
  }
  if (cert.keyUsages.length > 1) return {result: 'repeated-key-usage'};
  if (cert.extendedKeyUsages.length > 1) return {result: 'repeated-extended-key-usage'};
  if (new Set(cert.others.map(x => x.id)).size !== cert.others.length) return {result: 'repeated-extension'};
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
  if (cert.others.some(x => x.critical && !(x.id in readers))) return {result: 'unsupported-critical-extension'};
  let purpose = 'unrestricted';
  if (cert.extendedKeyUsages.length === 1) {
    purpose = purposeOf(cert.extendedKeyUsages[0], cert.keyUsages[0], permitted);
    if (purpose === null) return {result: 'eku-not-document-signing'};
  }
  return {result: 'certified', algo, publicKey, purpose, cert};
}

// The verifier: the certificate's own signature over its TBSCertificate stands in for a document
// signature here. No CSC service returned it.
export function verifierOutcome(c, settings = {}) {
  const key = certifiedKey(Buffer.from(c.certificate, 'base64'), settings);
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
