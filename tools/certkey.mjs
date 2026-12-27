import assert from 'node:assert/strict';
import {parameterSets} from './mu.mjs';
import {pqClaim} from './pqclaim.mjs';
import {AKI, BASIC_CONSTRAINTS, EXT_KEY_USAGE, KEY_USAGE, SKI, SUBJECT_ALT_NAME, authorityKeyIdValue,
  basicConstraintsValue, bitString, certificateExtensions, generalNamesValue, keyUsageValue,
  revocationPointers, serialNumberFits, subjectKeyIdValue} from './extensions.mjs';

// The certified identifier and public key of the selected key, read from its certificate under RFC 9881
// sections 2, 4 and 5 and RFC 5280 sections 4.2.1.3 and 4.2.1.12. The whole certificate is walked, and
// the form of its version, trailing fields, signatureAlgorithm and signatureValue is checked; beyond that, only what
// those rules need is interpreted.
// The results come in this order: malformed-der (the whole certificate, including a serial number whose value is longer than 20 octets, each Extension, the keyUsage and
// extendedKeyUsage values, and the values of basicConstraints, authorityKeyIdentifier, subjectKeyIdentifier
// and subjectAltName), repeated-key-usage, repeated-extended-key-usage, repeated-extension, the
// SPKI results, the keyUsage results, certificate-role-invalid, signature-algorithm-mismatch,
// signature-algorithm-not-allowed, certificate-name-invalid, revocation-extension-conflict, unsupported-critical-extension, then eku-not-document-signing.
// RFC 5280 section 4.2 refuses a critical extension that is not recognized or cannot be processed. Recognized here:
// keyUsage and extendedKeyUsage (processed), basicConstraints (read for the role rule below), the key
// identifiers (read), and subjectAltName (its GeneralNames are read but not compared: this component binds no
// identity, and the application checks and processes the names; certified does not mean that a name is well formed). Each of these is read whenever it is present, and one that is not
// DER or not of its type gives malformed-der: RFC 5280 section 4.2 has a recognized extension processed also when it is not
// critical, and that such a certificate is refused is a rule of this profile. certificatePolicies, nameConstraints, policyConstraints, inhibitAnyPolicy and
// every other extension are not processed, so they are refused when critical; this is not a full path validator. With the extended key usage extension present the certificate is used only for a listed
// purpose (RFC 5280 section 4.2.1.12), consistent with keyUsage too. purpose names the first of these that applies:
// documentSigning (RFC 9336), permitted (a purpose in the caller list, as in RFC 9336 section 4), anyExtendedKeyUsage,
// emailProtection, codeSigning (only with digitalSignature or no keyUsage, since RFC 5280 names digitalSignature for
// it), or unrestricted when the extension is absent; with none of them the result is eku-not-document-signing. The
// caller list is a client or verifier setting (settings.permittedPurposes, dotted OIDs) and never comes from the
// service. RFC 5280 has no rule on the extension in CA certificates; some verifiers apply one, so an accepted
// certificate can still be refused by them.
// certificate-role-invalid: the certificate contradicts itself about being a CA (RFC 5280 sections 4.2.1.3 and 4.2.1.9).
//   keyCertSign needs a basicConstraints with cA, critical or not.
//   pathLenConstraint needs cA, and keyCertSign when keyUsage is present, critical or not. Section 4.2.1.9 has a stricter and a weaker sentence
//   for an absent keyUsage; the weaker one is applied, as the chain check does for an issuer.
// A CA certificate that is consistent stays certified. The length of a key identifier is not checked: it serves path
// building and does not concern the role.
const mlDsaByOidDer = new Map([...parameterSets].map(([oid, set]) => [set.oidDer, oid]));
// keyEncipherment, dataEncipherment, keyAgreement, encipherOnly and decipherOnly; chain.mjs applies them to an issuer.
export const forbiddenBits = [2, 3, 4, 7, 8];
const allowedBits = [0, 1, 5, 6];            // digitalSignature, nonRepudiation, keyCertSign, cRLSign
const documentSigningBits = [0, 1];          // digitalSignature, nonRepudiation
// signature-algorithm-mismatch: the signature field of the tbsCertificate and signatureAlgorithm are not the same octets (RFC 5280
// sections 4.1.1.2 and 4.1.2.3), or they have parameters with an identifier whose parameters must be absent: ML-DSA (RFC 9881 section
// 3), or SLH-DSA and HashSLH-DSA (RFC 9909 sections 3 and 4). The parameters of another algorithm are not interpreted.
// signature-algorithm-not-allowed: both fields name HashML-DSA, which RFC 9881 section 8.3 says must not be used.
// certificate-name-invalid: the issuer is empty (RFC 5280 section 4.1.2.4), or the subject is empty in a certificate that has no
// critical subjectAltName (sections 4.1.2.6 and 4.2.1.6), or that has cA or cRLSign (section 4.1.2.6).
// Those sections say what a CA must do; that such a certificate is refused is a rule of this profile.
const signatureOids = (first, last) =>        // 2.16.840.1.101.3.4.3.first to last
  Array.from({length: last - first + 1}, (_, i) => '6086480165030403' + (first + i).toString(16));
export const withoutParameters = new Set([...signatureOids(17, 31), ...signatureOids(35, 46)]);
export const hashMlDsa = new Set(signatureOids(32, 34));
const DOCUMENT_SIGNING = '1.3.6.1.5.5.7.3.36', ANY = '2.5.29.37.0', EMAIL = '1.3.6.1.5.5.7.3.4', CODE = '1.3.6.1.5.5.7.3.3';

import {Malformed, dotted, tlv, walkCertificate} from './der.mjs';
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
  need(serialNumberFits(der.subarray(t[i].start, t[i].end)), 'serial number length');
  for (let k = 1; k <= 5; k++) need(t[i + k]?.tag === 0x30, 'tbs field');
  const spki = t[i + 5];
  const [alg, key, ...spkiRest] = children(der, spki);
  need(spkiRest.length === 0 && alg?.tag === 0x30 && key?.tag === 0x03, 'spki');
  const [oid, ...params] = children(der, alg);
  need(oid?.tag === 0x06 && params.length <= 1, 'algorithm');
  const [sigOid, ...sigParams] = children(der, sigAlg);
  need(sigOid?.tag === 0x06 && sigParams.length <= 1, 'signature algorithm');
  const keyUsages = [], extendedKeyUsages = [], others = [];
  let basicConstraints = null;
  const extensions = certificateExtensions(der, t);
  for (const {id, critical, value} of extensions) {
    if (id === EXT_KEY_USAGE) extendedKeyUsages.push(purposes(der, value));
    else if (id === KEY_USAGE) keyUsages.push(keyUsageValue(der, value));
    else {
      if (id === BASIC_CONSTRAINTS) basicConstraints = basicConstraintsValue(der, value);
      else if (id in readers) readers[id](der, value);
      others.push({id, critical, value: der.subarray(value.start, value.end)});
    }
  }
  return {
    tbsDer: der.subarray(tbs.off, tbs.end),
    serialNumber: der.subarray(t[i].start, t[i].end),
    algorithm: der.subarray(oid.start, oid.end).toString('hex'),
    parametersPresent: params.length === 1,
    keyBits: der.subarray(key.start, key.end),
    signatureAlgorithm: der.subarray(sigOid.start, sigOid.end).toString('hex'),
    signatureParametersPresent: sigParams.length === 1,
    signatureFieldsEqual: der.subarray(t[i + 1].off, t[i + 1].end).equals(der.subarray(sigAlg.off, sigAlg.end)),
    issuer: t[i + 2],
    subject: t[i + 4],
    issuerEmpty: t[i + 2].start === t[i + 2].end,
    subjectEmpty: t[i + 4].start === t[i + 4].end,
    signatureBits: bitString(der, sigValue),
    keyUsages,
    extendedKeyUsages,
    basicConstraints,
    revocationPointers: revocationPointers(der, extensions),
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
  const role = cert.basicConstraints, signsCertificates = cert.keyUsages.length === 1 && bitSet(cert.keyUsages[0], 5);
  if (signsCertificates && !role?.cA) return {result: 'certificate-role-invalid'};
  if (role && role.pathLen !== null && !(role.cA && (cert.keyUsages.length === 0 || signsCertificates))) return {result: 'certificate-role-invalid'};
  if (!cert.signatureFieldsEqual) return {result: 'signature-algorithm-mismatch'};
  if (cert.signatureParametersPresent && withoutParameters.has(cert.signatureAlgorithm)) return {result: 'signature-algorithm-mismatch'};
  if (hashMlDsa.has(cert.signatureAlgorithm)) return {result: 'signature-algorithm-not-allowed'};
  if (cert.issuerEmpty) return {result: 'certificate-name-invalid'};
  const signsCrls = cert.keyUsages.length === 1 && bitSet(cert.keyUsages[0], 6);
  const namedByExtension = cert.others.some(x => x.critical && x.id === SUBJECT_ALT_NAME);
  if (cert.subjectEmpty && (role?.cA || signsCrls || !namedByExtension)) return {result: 'certificate-name-invalid'};
  // RFC 9608 section 3. noRevAvail without a conflict changes nothing here: revocation is not checked, and a critical one is still refused below.
  if (cert.revocationPointers !== null && (cert.revocationPointers || role?.cA)) return {result: 'revocation-extension-conflict'};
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
