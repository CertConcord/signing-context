import assert from 'node:assert/strict';
import {Malformed, forbiddenBits, hashMlDsa, tlv, withoutParameters} from './certkey.mjs';
import {walkCertificate} from './der.mjs';
import {selectCertificate} from './credinfo.mjs';
import {parameterSets, publicKey, verifyPure} from './mu.mjs';
import {certificateValidity, checkValidity} from './validity.mjs';
import {AKI, BASIC_CONSTRAINTS, KEY_USAGE, NO_REV_AVAIL, SKI, authorityKeyIdValue, basicConstraintsValue, bit, bitString,
  certificateExtensions, keyUsageValue, kids, serialNumberFits, subjectKeyIdValue} from './extensions.mjs';

// Structural consistency of the array that credentials/info returns in "chain" mode (CSC API 2.2.0 section 11.7),
// using only the parts of RFC 5280 section 6.1 that need no trust anchor. The result gives no trust decision, does not
// show that the array reaches a trust anchor (a missing root is normal), and says nothing about revocation or the
// validity of the CA certificates (checkChainValidity below checks that). A result other than chain-consistent does not change the certificate selection and
// is no statement about the signature; the client does not embed or pass on that chain as checked, and obtains the chain
// in another way or leaves path building to the verifier. A request whose certificates member is not "chain" gives
// chain-not-requested, whatever the response is: the array of another mode is not the chain. The checks run in this order:
//   1. selection   selectCertificate; its result passes through.
//   2. length      at most 8 elements (a profile bound), before any other element than the end entity is parsed.
//   3. repeats     no two elements with the same encoding.
//   4. parsing     every element passes the certificate walk of der.mjs and certificateExtensions of extensions.mjs,
//                  repeats no extension, and has a signatureValue without unused bits; the later steps read the extension values that they use.
//   5. each pair (element i, its issuer element i + 1), from the end entity up:
//      a. the tbsCertificate signature field equals the outer signatureAlgorithm;
//      b. an issuer key that is neither ML-DSA nor pure SLH-DSA gives chain-unsupported (RSA, ECDSA, HashSLH-DSA or
//         composite CAs are legal but not verified here), and so does an SLH-DSA key that the runtime cannot import,
//         after its form was read; the signature algorithm must be the identifier of the issuer key's parameter set
//         with absent parameters (RFC 9881 section 2, RFC 9909 sections 3 and 4);
//      c. the issuer and the subject of element i + 1 are not empty, or the result is chain-name-invalid (RFC 5280 sections
//         4.1.2.4 and 4.1.2.6; a CA needs a subject, also with a subjectAltName). Selection checks the end entity;
//         then the issuer name of element i is byte-equal to the subject of element i + 1 (a profile rule; the comparison
//         rules of RFC 5280 section 7.1 are not applied);
//      d. the signature of element i verifies as pure ML-DSA or pure SLH-DSA, with the empty context, over its DER
//         tbsCertificate under the issuer key. The security categories of the two keys are not compared;
//      e. the issuer has no critical extension other than basicConstraints and keyUsage, and no nameConstraints,
//         policyConstraints or inhibitAnyPolicy, critical or not, because RFC 5280 section 6.1.4 (g), (i) and (j)
//         apply them whenever they are present and this check does not; each gives chain-unsupported and its value is
//         not read. certificatePolicies and policyMappings that are not critical are skipped: no policy is processed;
//         so are subjectAltName and extendedKeyUsage, because section 6.1.4 (o) asks only for the extensions that are
//         relevant to path processing and this check does not use them;
//         then basicConstraints with cA true, and keyCertSign when keyUsage is present (RFC 5280 sections 4.2.1.9 and
//         4.2.1.3); both values are read first, and a malformed one gives chain-malformed at this step; then no noRevAvail, or the
//         result is chain-revocation-extension-conflict: RFC 9608 section 3 does not allow it in the certificate of a CA and has the relying party
//         consider such a certificate invalid. Its value is not read. That a self-signed last element, which can be the trust anchor, is
//         refused too is a rule of this profile; then no bit of a
//         present keyUsage that is forbidden for an ML-DSA key (RFC 9881 section 5) or an SLH-DSA key (RFC 9909
//         section 6), or the result is chain-issuer-key-usage. Of the bits of which both ask for at least one,
//         keyCertSign is there already;
//      f. its pathLenConstraint is not exceeded by the non-self-issued intermediates below it (section 6.1.4 (l), (m));
//      g. an issuer that is not the last element has a serial number of at most 20 octets by its value, or the result is chain-malformed
//         (RFC 5280 section 4.1.2.2; step 6 has the last element);
//         then the key identifiers: the AKI of element i and the SKI of the issuer are parsed here, and a malformed value gives
//         chain-malformed at this step. When both an AKI keyIdentifier and the SKI are present they must be byte-equal,
//         and an AKI authorityCertSerialNumber must equal the issuer serial number; otherwise the result is
//         chain-key-identifier-mismatch. Path validation (RFC 5280 section 6.1) does not compare key identifiers and
//         section 4.2.1.1 uses them for path building, so after a verified signature this result does not show that
//         the issuance is false: it means that a verifier which builds paths by key identifier or issuer serial number
//         may not build this chain; some verifiers do not build such a chain. A legal cross certificate for the same CA key has another
//         serial number and also gives it. An absent AKI, keyIdentifier, serial number or SKI is not compared and not
//         refused, and authorityCertIssuer is read but not compared.
//   An element is self-issued when its own issuer and subject are byte-equal, the rule of step 5c.
//   6. a self-issued last element whose tbsCertificate and outer algorithms agree must verify under its own key, or
//      the result is chain-unsupported: self-issued is not self-signed, and with no issuer in the array a key
//      rollover certificate (the new key signed by the old one) cannot be told from a broken root. A last element
//      that is not self-issued has no issuer in the array, so its signature is not verified; it gives
//      chain-algorithm-mismatch when its two algorithm fields differ, have parameters with an identifier of
//      withoutParameters, or name HashML-DSA; then its serial number has the limit of step 5g and its AKI is read, and a malformed one gives chain-malformed. The serial number of a
//      self-signed last element has no limit: it can be the trust anchor, which RFC 5280 section 6.1 does not count as part of the path, and the length changes nothing that the key may do. A self-signed last element with both an AKI keyIdentifier and an SKI must
//      have them equal, or the result is chain-key-identifier-mismatch.
const MAX = 8;
// nameConstraints, policyConstraints and inhibitAnyPolicy.
const PATH_CONSTRAINTS = new Set(['551d1e', '551d24', '551d36']);
// The pure SLH-DSA identifiers of RFC 9909 section 3, 2.16.840.1.101.3.4.3.20 to 31, with the public-key and signature sizes of
// FIPS 205 Table 2.
const slhDsaSizes = [['128s', 32, 7856], ['128f', 32, 17088], ['192s', 48, 16224], ['192f', 48, 35664], ['256s', 64, 29792], ['256f', 64, 49856]];
const slhDsaSets = ['SHA2', 'SHAKE'].flatMap((hash, h) => slhDsaSizes.map(([name, publicKey, signature], i) =>
  ({name: `SLH-DSA-${hash}-${name}`, oidDer: '6086480165030403' + (20 + 6 * h + i).toString(16), publicKey, signature, slhDsa: true})));
const issuerSets = new Map([...parameterSets.values(), ...slhDsaSets].map(set => [set.oidDer, set]));
const need = (condition, why) => {if (!condition) throw new Malformed(why);};
const raw = (der, node) => der.subarray(node.off, node.end);
const emptyName = name => name.length === 2;        // a SEQUENCE without content
const body = (der, node) => der.subarray(node.start, node.end);

// A signature BIT STRING has no unused bits.
function signatureBits(der, node) {
  const b = bitString(der, node);
  need(b[0] === 0, 'signature unused bits');
  return b;
}

function parse(der) {
  walkCertificate(der);
  const top = tlv(der, 0, der.length);
  need(top.tag === 0x30 && top.next === der.length, 'certificate');
  const [tbs, sigAlg, sigValue, ...rest] = kids(der, top);
  need(rest.length === 0 && tbs?.tag === 0x30 && sigAlg?.tag === 0x30 && sigValue?.tag === 0x03, 'certificate');
  const t = kids(der, tbs);
  const i = t[0]?.tag === 0xa0 ? 1 : 0;
  need(t[i]?.tag === 0x02, 'serial');
  for (let k = 1; k <= 5; k++) need(t[i + k]?.tag === 0x30, 'tbs field');
  const [spkiAlg, keyBits, ...spkiRest] = kids(der, t[i + 5]);
  need(spkiRest.length === 0 && spkiAlg?.tag === 0x30 && keyBits?.tag === 0x03, 'spki');
  const [keyOid, ...keyParams] = kids(der, spkiAlg);
  need(keyOid?.tag === 0x06 && keyParams.length <= 1, 'spki algorithm');
  const [sigOid, ...sigParams] = kids(der, t[i + 1]);         // the tbsCertificate signature field
  need(sigOid?.tag === 0x06 && sigParams.length <= 1, 'signature algorithm');
  const ext = new Map();
  for (const {id, critical, value} of certificateExtensions(der, t)) {
    need(!ext.has(id), 'repeated extension');
    ext.set(id, {critical, value});
  }
  return {
    der, tbs: raw(der, tbs), tbsSigAlg: raw(der, t[i + 1]), sigAlg: raw(der, sigAlg),
    sigOid: body(der, sigOid).toString('hex'), sigParams: sigParams.length === 1,
    serial: body(der, t[i]), issuer: raw(der, t[i + 2]), subject: raw(der, t[i + 4]),
    keyOid: body(der, keyOid).toString('hex'), keyParams: keyParams.length === 1, keyBits: bitString(der, keyBits),
    signature: signatureBits(der, sigValue), ext
  };
}

// The readers of extensions.mjs, with the defaults of an absent extension.
function basicConstraints(c) {
  const x = c.ext.get(BASIC_CONSTRAINTS);
  return x ? basicConstraintsValue(c.der, x.value) : {cA: false, pathLen: null};
}
function keyUsage(c) {
  const x = c.ext.get(KEY_USAGE);
  return x ? keyUsageValue(c.der, x.value) : null;
}
function subjectKeyId(c) {
  const x = c.ext.get(SKI);
  return x ? subjectKeyIdValue(c.der, x.value) : null;
}
function authorityKeyId(c) {
  const x = c.ext.get(AKI);
  return x ? authorityKeyIdValue(c.der, x.value) : {keyId: null, serial: null};
}
function keyIdentifiersAgree(c, issuer) {
  const a = authorityKeyId(c), s = subjectKeyId(issuer);
  if (a.keyId !== null && s !== null && !a.keyId.equals(s)) return false;
  return a.serial === null || a.serial.equals(issuer.serial);
}

// The ML-DSA or pure SLH-DSA key of a certificate under the SPKI rules only (RFC 9881 section 2, RFC 9909 sections 3 and 5), or null
// for another algorithm and for an SLH-DSA key that the runtime cannot import. Any octets of the right length are an SLH-DSA key,
// so an import that fails after the length was read says that the runtime has no SLH-DSA, and nothing about the key.
function issuerKey(c, importKey) {
  const set = issuerSets.get(c.keyOid);
  if (!set) return null;
  need(!c.keyParams && c.keyBits[0] === 0 && c.keyBits.length - 1 === set.publicKey, 'issuer public key');
  const key = c.keyBits.subarray(1);
  if (set.slhDsa) try {importKey({...set}, key);} catch {return null;}
  return {set, key};
}
// issuerKey with at most one call of importKey for each certificate, for one check: one that would give another result the second time changes nothing.
const keysOnce = importKey => {
  const keys = new Map();
  return c => {
    if (!keys.has(c)) keys.set(c, issuerKey(c, importKey));
    return keys.get(c);
  };
};
const selfIssued = c => c.issuer.equals(c.subject);

// What signingcertchain.mjs reads of an element of a consistent chain. parseCertificate of certkey.mjs refuses a serial number of more than 20 octets, which a
// self-signed last element can have here.
export function issuedAs(der) {
  const c = parse(der);
  return {der, issuer: c.issuer, serialNumber: c.serial, selfIssued: selfIssued(c)};
}

// The signature algorithm of c under the key of issuer: another issuer key than ML-DSA or pure SLH-DSA is unsupported.
function signedBy(c, issuer, keyOf) {
  if (!c.tbsSigAlg.equals(c.sigAlg)) return 'chain-algorithm-mismatch';
  const k = keyOf(issuer);
  if (k === null) return 'chain-unsupported';
  if (c.sigOid !== k.set.oidDer || c.sigParams) return 'chain-algorithm-mismatch';
  return null;
}
const verifies = (c, issuer, keyOf) => {
  const k = keyOf(issuer);
  return verifyPure(k.set, k.key, c.tbs, c.signature.subarray(1));
};

// settings.importKey stands in for the key import of the runtime, so that a runtime without SLH-DSA can be tested. It gets a copy
// of the parameter set, so it cannot change a later call. It is called at most once for an element in a check; verifyPure loads the key by itself.
export function checkChain(request, response, settings = {}) {
  const {importKey = publicKey} = settings, keyOf = keysOnce(importKey);
  if (request.certificates !== 'chain') return {result: 'chain-not-requested'};
  const selected = selectCertificate(request, response, settings);
  if (selected.result !== 'selected') return {result: selected.result};
  const list = response.cert.certificates;
  if (list.length > MAX) return {result: 'chain-too-long'};
  if (new Set(list).size !== list.length) return {result: 'chain-repeated'};
  let certs;
  try {
    certs = list.map(s => parse(Buffer.from(s, 'base64')));
  } catch (e) {
    if (e instanceof Malformed) return {result: 'chain-malformed'};
    throw e;
  }
  try {
    for (let i = 0; i + 1 < certs.length; i++) {
      const c = certs[i], issuer = certs[i + 1];
      const alg = signedBy(c, issuer, keyOf);
      if (alg) return {result: alg};
      if (emptyName(issuer.issuer) || emptyName(issuer.subject)) return {result: 'chain-name-invalid'};
      if (!c.issuer.equals(issuer.subject)) return {result: 'chain-name-mismatch'};
      if (!verifies(c, issuer, keyOf)) return {result: 'chain-signature-invalid'};
      for (const [id, x] of issuer.ext) {
        if (PATH_CONSTRAINTS.has(id) || x.critical && id !== BASIC_CONSTRAINTS && id !== KEY_USAGE) return {result: 'chain-unsupported'};
      }
      const bc = basicConstraints(issuer), ku = keyUsage(issuer);
      if (!bc.cA || (ku !== null && !bit(ku, 5))) return {result: 'chain-issuer-not-ca'};
      if (issuer.ext.has(NO_REV_AVAIL)) return {result: 'chain-revocation-extension-conflict'};
      if (ku !== null && forbiddenBits.some(n => bit(ku, n))) return {result: 'chain-issuer-key-usage'};
      // Non-self-issued intermediates between the end entity and this issuer (RFC 5280 section 6.1.4 (l), (m)).
      const below = certs.slice(1, i + 1).filter(x => !selfIssued(x)).length;
      if (bc.pathLen !== null && BigInt(below) > bc.pathLen) return {result: 'chain-path-length'};
      if (i + 2 < certs.length) need(serialNumberFits(issuer.serial), 'serial number length');
      if (!keyIdentifiersAgree(c, issuer)) return {result: 'chain-key-identifier-mismatch'};
    }
    const last = certs.at(-1);
    if (selfIssued(last)) {
      if (!last.tbsSigAlg.equals(last.sigAlg)) return {result: 'chain-algorithm-mismatch'};
      if (signedBy(last, last, keyOf) !== null || !verifies(last, last, keyOf)) return {result: 'chain-unsupported'};
      const a = authorityKeyId(last), s = subjectKeyId(last);
      if (a.keyId !== null && s !== null && !a.keyId.equals(s)) return {result: 'chain-key-identifier-mismatch'};
    } else {
      if (!last.tbsSigAlg.equals(last.sigAlg)) return {result: 'chain-algorithm-mismatch'};
      if (last.sigParams && withoutParameters.has(last.sigOid)) return {result: 'chain-algorithm-mismatch'};
      if (hashMlDsa.has(last.sigOid)) return {result: 'chain-algorithm-mismatch'};
      need(serialNumberFits(last.serial), 'serial number length');
      authorityKeyId(last);        // read for its form only: its issuer is not in the array
    }
  } catch (e) {
    if (e instanceof Malformed) return {result: 'chain-malformed'};
    throw e;
  }
  return {result: 'chain-consistent', length: certs.length};
}

// Validity of the CA elements at a given time (RFC 5280 section 6.1.3 (a)(2)), after checkChain. The end entity,
// element 0, stays with checkValidity and is not read here. A self-signed last element is exempt and its validity is
// not read: it can be the trust anchor, which section 6.1 does not count as a certificate of the path, and relying
// parties use anchors after their notAfter; the result says so in lastElementChecked. A last element that is not
// self-signed is an intermediate and is checked. After chain-consistent a self-issued last element verifies under its
// own key, so here it is self-signed. As in checkValidity, every result that does not depend on the time comes first,
// so two inputs that differ only in the time agree on every earlier result:
//   1. checkChain; a result other than chain-consistent passes through.
//   2. for elements 1 upward: a Validity that is not read under the Time rules of validity.mjs gives
//      chain-validity-malformed, and notBefore after notAfter gives chain-validity-period-empty, with the index.
//   3. the time: whole seconds since 1970, as in checkValidity; anything else gives time-unavailable.
//   4. for elements 1 upward: before notBefore gives chain-element-not-yet-valid, after notAfter
//      chain-element-expired, with the index; both bounds are inclusive.
// The result states only the time that was given. The verifier checks at its own time, and a chain that is valid when
// the client submits can expire before the service signs or the verifier checks. No CA period has to contain the
// period of the element below it.
export function checkChainValidity(request, response, now, settings = {}) {
  const chain = checkChain(request, response, settings);
  if (chain.result !== 'chain-consistent') return chain;
  const list = response.cert.certificates.map(x => Buffer.from(x, 'base64'));
  const lastSelfSigned = selfIssued(parse(list.at(-1)));
  const checked = lastSelfSigned ? list.length - 1 : list.length;
  const periods = [];
  for (let i = 1; i < checked; i++) {
    const v = certificateValidity(list[i]);
    if (v === null) return {result: 'chain-validity-malformed', index: i};
    if (v.notBefore > v.notAfter) return {result: 'chain-validity-period-empty', index: i};
    periods.push([i, v]);
  }
  if (!Number.isSafeInteger(now) || now < 0) return {result: 'time-unavailable'};
  for (const [i, v] of periods) {
    if (now < v.notBefore) return {result: 'chain-element-not-yet-valid', index: i};
    if (now > v.notAfter) return {result: 'chain-element-expired', index: i};
  }
  return {result: 'chain-valid-at-time', length: list.length, lastElementChecked: list.length > 1 && !lastSelfSigned};
}

const results = ['chain-consistent', 'chain-too-long', 'chain-repeated', 'chain-malformed', 'chain-algorithm-mismatch',
  'chain-unsupported', 'chain-name-mismatch', 'chain-signature-invalid', 'chain-issuer-not-ca', 'chain-path-length'];
const validityResults = ['chain-valid-at-time', 'chain-validity-malformed', 'chain-validity-period-empty',
  'time-unavailable', 'chain-element-not-yet-valid', 'chain-element-expired'];
const keyIdentifierResults = ['chain-consistent', 'chain-key-identifier-mismatch', 'chain-malformed', 'chain-unsupported',
  'chain-signature-invalid', 'malformed-der'];

// Elements name a certificate of cert-key-cases.json or a variant of the corpus (chain-cases.json or
// key-identifier-cases.json, or chain-validity-cases.json with kind 'validity'). The variants were made once
// with the public RFC 9881 test keys of private-key-cases.json; they prove nothing about a real issuer.
export function replayChainCases(doc, certKeyDoc, kind = 'chain') {
  const der = ref => ref.certificate !== undefined ? certKeyDoc.certificates[ref.certificate].der : doc.certificates[ref.variant].der;
  const ids = new Set();
  for (const c of doc.cases) {
    assert(!ids.has(c.id) && c.actor === 'client', c.id);
    ids.add(c.id);
    const response = structuredClone(c.response);
    response.cert.certificates = response.cert.certificates.map(der);
    if (kind !== 'validity') {
      assert.equal(checkChain(c.request, response).result, c.expect, c.id);
      continue;
    }
    const got = checkChainValidity(c.request, response, c.now);
    assert.equal(got.result, c.expect, c.id);
    assert.equal(got.index, c.index, c.id);
    assert.equal(got.lastElementChecked, c.lastElementChecked, c.id);
    if (c.endEntity !== undefined) assert.equal(checkValidity(c.request, response, c.now).result, c.endEntity, c.id);
  }
  if (kind === 'validity') {
    for (const r of validityResults) assert(doc.cases.some(c => c.expect === r), r);
    assert(doc.cases.some(c => !validityResults.includes(c.expect)), 'pass-through');
    return doc.cases.length;
  }
  const required = kind === 'chain' ? results : keyIdentifierResults;
  for (const r of required) assert(doc.cases.some(c => c.expect === r), r);
  if (kind === 'chain') assert(doc.cases.some(c => !results.includes(c.expect)), 'pass-through');
  else assert(doc.cases.every(c => required.includes(c.expect)), 'key identifier results');
  return doc.cases.length;
}
