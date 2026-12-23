import assert from 'node:assert/strict';
import {Malformed, tlv} from './certkey.mjs';
import {selectCertificate} from './credinfo.mjs';
import {parameterSets, verifyPure} from './mu.mjs';
import {certificateValidity, checkValidity} from './validity.mjs';

// Structural consistency of the array that credentials/info returns in "chain" mode (CSC API 2.2.0 section 11.7),
// using only the parts of RFC 5280 section 6.1 that need no trust anchor. The result gives no trust decision, does not
// show that the array reaches a trust anchor (a missing root is normal), and says nothing about revocation or the
// validity of the CA certificates (checkChainValidity below checks that). A result other than chain-consistent does not change the certificate selection and
// is no statement about the signature; the client does not embed or pass on that chain as checked, and obtains the chain
// in another way or leaves path building to the verifier. The checks run in this order:
//   1. selection   selectCertificate; its result passes through.
//   2. length      at most 8 elements (a profile bound), before any parsing.
//   3. repeats     no two elements with the same encoding.
//   4. parsing     every element is a DER certificate.
//   5. each pair (element i, its issuer element i + 1), from the end entity up:
//      a. the tbsCertificate signature field equals the outer signatureAlgorithm;
//      b. an issuer key that is not ML-DSA gives chain-unsupported (RSA, ECDSA, SLH-DSA or composite CAs are legal
//         but not verified here); the signature algorithm must be the ML-DSA identifier of the issuer key's parameter
//         set with absent parameters (RFC 9881 section 2);
//      c. the issuer name of element i is byte-equal to the subject of element i + 1 (a profile rule; the comparison
//         rules of RFC 5280 section 7.1 are not applied);
//      d. the signature of element i verifies as pure ML-DSA over its DER tbsCertificate under the issuer key;
//      e. the issuer has no critical extension other than basicConstraints and keyUsage (unknown, name constraints
//         and policy extensions give chain-unsupported), basicConstraints with cA true, and keyCertSign when keyUsage
//         is present (RFC 5280 sections 4.2.1.9 and 4.2.1.3); the issuer key is read with the SPKI rules only;
//      f. its pathLenConstraint is not exceeded by the non-self-issued intermediates below it (section 6.1.4 (l), (m));
//      g. key identifiers: the AKI of element i and the SKI of the issuer are parsed here, and a malformed value gives
//         chain-malformed at this step. When both an AKI keyIdentifier and the SKI are present they must be byte-equal,
//         and an AKI authorityCertSerialNumber must equal the issuer serial number; otherwise the result is
//         chain-key-identifier-mismatch. Path validation (RFC 5280 section 6.1) does not compare key identifiers and
//         section 4.2.1.1 uses them for path building, so after a verified signature this result does not show that
//         the issuance is false: it means that a verifier which builds paths by key identifier or issuer serial number
//         may not build this chain; some verifiers do not build such a chain. A legal cross certificate for the same CA key has another
//         serial number and also gives it. An absent AKI, keyIdentifier, serial number or SKI is not compared and not
//         refused, and authorityCertIssuer is read but not compared.
//   6. a self-issued last element whose tbsCertificate and outer algorithms agree must verify under its own key, or
//      the result is chain-unsupported: self-issued is not self-signed, and with no issuer in the array a key
//      rollover certificate (the new key signed by the old one) cannot be told from a broken root. A last element
//      that is not self-issued is accepted. A self-signed last element with both an AKI keyIdentifier and an SKI must
//      have them equal, or the result is chain-key-identifier-mismatch.
const MAX = 8;
const mlDsaByOidDer = new Map([...parameterSets].map(([oid, set]) => [set.oidDer, {oid, ...set}]));
const BASIC_CONSTRAINTS = '551d13', KEY_USAGE = '551d0f', AKI = '551d23', SKI = '551d0e';
const need = (condition, why) => {if (!condition) throw new Malformed(why);};

function kids(der, node) {
  const out = [];
  for (let off = node.start; off < node.end;) {const c = tlv(der, off, node.end); out.push(c); off = c.next;}
  return out;
}
const raw = (der, node) => der.subarray(node.off, node.end);
const body = (der, node) => der.subarray(node.start, node.end);

// A DER BIT STRING with zero unused bits beyond its length (X.690 section 11.2).
function bitString(der, node) {
  const b = body(der, node);
  need(b.length >= 1 && b[0] <= 7 && (b.length > 1 || b[0] === 0), 'bit string');
  need(b.length === 1 || (b.at(-1) & ((1 << b[0]) - 1)) === 0, 'unused bits');
  return b;
}
const bit = (b, n) => n < (b.length - 1) * 8 - b[0] && (b[1 + (n >> 3)] >> (7 - (n & 7)) & 1) === 1;

// A signature BIT STRING has no unused bits.
function signatureBits(der, node) {
  const b = bitString(der, node);
  need(b[0] === 0, 'signature unused bits');
  return b;
}

function parse(der) {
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
  const tail = t.slice(i + 6);
  const e = tail.find(x => x.tag === 0xa3);
  if (e) {
    const [list, ...extRest] = kids(der, e);
    need(list?.tag === 0x30 && extRest.length === 0, 'extensions');
    for (const x of kids(der, list)) {
      need(x.tag === 0x30, 'extension');
      const p = kids(der, x);
      need(p.length >= 2 && p.length <= 3 && p[0].tag === 0x06 && p.at(-1).tag === 0x04, 'extension');
      let critical = false;
      if (p.length === 3) {
        need(p[1].tag === 0x01 && p[1].end - p[1].start === 1 && der[p[1].start] === 0xff, 'critical DEFAULT FALSE');
        critical = true;
      }
      const id = body(der, p[0]).toString('hex');
      need(!ext.has(id), 'repeated extension');
      ext.set(id, {critical, value: p.at(-1)});
    }
  }
  return {
    der, tbs: raw(der, tbs), tbsSigAlg: raw(der, t[i + 1]), sigAlg: raw(der, sigAlg),
    sigOid: body(der, sigOid).toString('hex'), sigParams: sigParams.length === 1,
    serial: body(der, t[i]), issuer: raw(der, t[i + 2]), subject: raw(der, t[i + 4]),
    keyOid: body(der, keyOid).toString('hex'), keyParams: keyParams.length === 1, keyBits: bitString(der, keyBits),
    signature: signatureBits(der, sigValue), ext
  };
}

// basicConstraints ::= SEQUENCE { cA BOOLEAN DEFAULT FALSE, pathLenConstraint INTEGER (0..MAX) OPTIONAL }
// MAX has no bound in RFC 5280: any non-negative minimal DER INTEGER is read, and one above the chain length does
// not restrict it.
function basicConstraints(c) {
  const x = c.ext.get(BASIC_CONSTRAINTS);
  if (!x) return {cA: false, pathLen: null};
  const der = c.der, seq = tlv(der, x.value.start, x.value.end);
  need(seq.tag === 0x30 && seq.next === x.value.end, 'basicConstraints');
  const p = kids(der, seq);
  let k = 0, cA = false, pathLen = null;
  if (p[k]?.tag === 0x01) {
    need(p[k].end - p[k].start === 1 && der[p[k].start] === 0xff, 'cA DEFAULT FALSE');
    cA = true; k++;
  }
  if (p[k]?.tag === 0x02) {
    const v = body(der, p[k]);
    need(v.length >= 1 && !(v.length > 1 && v[0] === 0 && v[1] < 0x80), 'pathLen not minimal');
    need(v[0] < 0x80, 'pathLen negative');
    pathLen = BigInt('0x' + v.toString('hex')); k++;
  }
  need(k === p.length, 'basicConstraints');
  return {cA, pathLen};
}
function keyUsage(c) {
  const x = c.ext.get(KEY_USAGE);
  if (!x) return null;
  const b = tlv(c.der, x.value.start, x.value.end);
  need(b.tag === 0x03 && b.next === x.value.end, 'keyUsage');
  return bitString(c.der, b);
}

// SubjectKeyIdentifier ::= KeyIdentifier (OCTET STRING); null when absent.
function subjectKeyId(c) {
  const x = c.ext.get(SKI);
  if (!x) return null;
  const o = tlv(c.der, x.value.start, x.value.end);
  need(o.tag === 0x04 && o.next === x.value.end, 'SKI');
  return body(c.der, o);
}
// AuthorityKeyIdentifier ::= SEQUENCE { keyIdentifier [0] OPTIONAL, authorityCertIssuer [1] OPTIONAL,
//   authorityCertSerialNumber [2] OPTIONAL }, with [1] and [2] both present or both absent (X.509 section 9.2.2.1).
function authorityKeyId(c) {
  const x = c.ext.get(AKI);
  if (!x) return {keyId: null, serial: null};
  const seq = tlv(c.der, x.value.start, x.value.end);
  need(seq.tag === 0x30 && seq.next === x.value.end, 'AKI');
  const p = kids(c.der, seq);
  let k = 0, keyId = null, issuerNames = null, serial = null;
  if (p[k]?.tag === 0x80) keyId = body(c.der, p[k++]);
  if (p[k]?.tag === 0xa1) issuerNames = p[k++];
  if (p[k]?.tag === 0x82) serial = body(c.der, p[k++]);
  need(k === p.length, 'AKI fields');
  need((issuerNames === null) === (serial === null), 'AKI issuer and serial');
  return {keyId, serial};
}
function keyIdentifiersAgree(c, issuer) {
  const a = authorityKeyId(c), s = subjectKeyId(issuer);
  if (a.keyId !== null && s !== null && !a.keyId.equals(s)) return false;
  return a.serial === null || a.serial.equals(issuer.serial);
}

// The ML-DSA key of a certificate under the SPKI rules only (RFC 9881 section 2), or null for another algorithm.
function mlDsaKey(c) {
  const set = mlDsaByOidDer.get(c.keyOid);
  if (!set) return null;
  need(!c.keyParams && c.keyBits[0] === 0 && c.keyBits.length - 1 === set.publicKey, 'ML-DSA public key');
  return {set, key: c.keyBits.subarray(1)};
}
const selfIssued = c => c.issuer.equals(c.subject);

// The signature of c under the key of issuer: a non-ML-DSA issuer key is unsupported.
function signedBy(c, issuer) {
  if (!c.tbsSigAlg.equals(c.sigAlg)) return 'chain-algorithm-mismatch';
  const k = mlDsaKey(issuer);
  if (k === null) return 'chain-unsupported';
  if (c.sigOid !== k.set.oidDer || c.sigParams) return 'chain-algorithm-mismatch';
  return null;
}
const verifies = (c, issuer) => {
  const k = mlDsaKey(issuer);
  return verifyPure(k.set, k.key, c.tbs, c.signature.subarray(1));
};

export function checkChain(request, response, settings = {}) {
  assert.equal(request.certificates, 'chain', 'request');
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
      const alg = signedBy(c, issuer);
      if (alg) return {result: alg};
      if (!c.issuer.equals(issuer.subject)) return {result: 'chain-name-mismatch'};
      if (!verifies(c, issuer)) return {result: 'chain-signature-invalid'};
      for (const [id, x] of issuer.ext) if (x.critical && id !== BASIC_CONSTRAINTS && id !== KEY_USAGE) return {result: 'chain-unsupported'};
      const bc = basicConstraints(issuer), ku = keyUsage(issuer);
      if (!bc.cA || (ku !== null && !bit(ku, 5))) return {result: 'chain-issuer-not-ca'};
      // Non-self-issued intermediates between the end entity and this issuer (RFC 5280 section 6.1.4 (l), (m)).
      const below = certs.slice(1, i + 1).filter(x => !selfIssued(x)).length;
      if (bc.pathLen !== null && BigInt(below) > bc.pathLen) return {result: 'chain-path-length'};
      if (!keyIdentifiersAgree(c, issuer)) return {result: 'chain-key-identifier-mismatch'};
    }
    const last = certs.at(-1);
    if (selfIssued(last)) {
      if (!last.tbsSigAlg.equals(last.sigAlg)) return {result: 'chain-algorithm-mismatch'};
      if (signedBy(last, last) !== null || !verifies(last, last)) return {result: 'chain-unsupported'};
      const a = authorityKeyId(last), s = subjectKeyId(last);
      if (a.keyId !== null && s !== null && !a.keyId.equals(s)) return {result: 'chain-key-identifier-mismatch'};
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
  'chain-signature-invalid'];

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
