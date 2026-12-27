import assert from 'node:assert/strict';
import {Malformed, certifiedKey} from './certkey.mjs';
import {CERTIFICATE_POLICIES, QC_STATEMENTS, policyValues, qcStatementValues} from './extensions.mjs';
import {compareName, isTooLong, rdnsOf} from './names.mjs';

// The client selects the signing certificate from a CSC API 2.2.0 credentials/info response. The fields are
// defined in the credentialInfo table of section 11.6, and section 11.7 returns them. The checks run in this
// fixed order, so an input with two faults has one result:
//   1. key/status        REQUIRED: "enabled" passes, "disabled" is refused, an absent or other value is refused.
//   2. certificates      the parameter the client sent, "single" when omitted. "none" leaves no certificate.
//   3. cert/certificates present and not empty; one element for "single". The chain is not validated.
//   4. elements          canonical base64.
//   5. first element     the end-entity certificate, read by certifiedKey with the client settings (the permitted
//                        purposes); its result passes through unchanged.
//   6. key/algo          REQUIRED: lists the SPKI algorithm of the first element.
//   7. cert/status       OPTIONAL: absent leaves the status unknown; "valid" passes; the other values are refused.
//   8. cert/serialNumber, an unsigned hex integer, compared by value with the serial number read as a DER INTEGER;
//      a negative serial number matches no string. REQUIRED with certInfo true.
//   9. cert/issuerDN, then cert/subjectDN, when present: a string that names.mjs reads and compares with the name of the first element.
//  10. cert/qcStatements, then cert/policy, when present: an array of dotted OBJECT IDENTIFIERs, each of them in that extension of the
//      first element, which is read only then. A value of the certificate that the array does not list is not refused.
//  11. SCAL         OPTIONAL: absent, or exactly the string "1" or "2" of the parameter table; a number is refused.
//  12. multisign    absent, or an integer of 1 or more. CSC makes it REQUIRED; its absence is reported, not refused.
//  13. cert/issuerDN, then cert/subjectDN: REQUIRED with certInfo true. Their absence comes last, so that a response without them still
//      gets the result of every other check.
// A serial number, a name, or an identifier of step 10 with more characters than names.mjs allows gives a result of its own, before its grammar is read.
// Names, statements and policies are always taken from the certificate; the response can only contradict it.
// The result says linked for SCAL "2" and not-linked for "1" and for an absent SCAL, which CSC defaults to "1". Linked is
// what the service says about its own activation data. The client cannot verify it, so it is no check of the service, and
// it shows neither full SCAL2 (CSC Note 39) nor sole control. The value of multisign is an upper limit and is not used.
// key/len is not compared: CSC defines it as a length in bits and does not say what that is for ML-DSA.
// The response does not prove which key signs. The returned signature is still checked under the certified key.
// This function takes the body alone. readCredentialInfo in discovery.mjs checks the request and the HTTP status first.
const keyStatuses = new Set(['enabled', 'disabled']);
const certStatuses = new Set(['valid', 'expired', 'revoked', 'suspended']);
const certificateModes = new Set(['none', 'single', 'chain']);
const canonicalBase64 = s => typeof s === 'string' && s.length > 0 && Buffer.from(s, 'base64').toString('base64') === s;
const hexInteger = s => typeof s === 'string' && /^[0-9A-Fa-f]+$/.test(s) ? BigInt('0x' + s) : null;
// The value of the contents of a DER INTEGER, two's complement (X.690 section 8.3.3).
const integerValue = bytes => {
  if (bytes.length === 0) return 0n;
  const v = BigInt('0x' + bytes.toString('hex'));
  return bytes[0] & 0x80 ? v - (1n << BigInt(8 * bytes.length)) : v;
};

const NAMES = [['issuerDN', 'issuer', 'issuer-dn'], ['subjectDN', 'subject', 'subject-dn']];
const LISTS = [['qcStatements', QC_STATEMENTS, qcStatementValues, 'qc-statements'], ['policy', CERTIFICATE_POLICIES, policyValues, 'policy']];
const isIdentifier = s => /^(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*))+$/.test(s);

// The members of cert that restate the certificate: the result that refuses, or what each of them shows.
function restated(cert, der, certificate) {
  const shows = {};
  for (const [member, field, prefix] of NAMES) {
    shows[member] = cert[member] === undefined ? 'absent' : compareName(cert[member], rdnsOf(der, certificate[field]));
    if (['over-limit', 'malformed', 'mismatch', 'reversed'].includes(shows[member])) return {result: `${prefix}-${shows[member]}`};
  }
  for (const [member, id, values, prefix] of LISTS) {
    const listed = cert[member];
    shows[member] = listed === undefined ? 'absent' : 'in-certificate';
    if (listed === undefined) continue;
    if (!Array.isArray(listed) || !listed.every(x => typeof x === 'string')) return {result: `${prefix}-malformed`};
    if (listed.some(isTooLong)) return {result: `${prefix}-over-limit`};
    if (!listed.every(isIdentifier)) return {result: `${prefix}-malformed`};
    const extension = certificate.others.find(x => x.id === id);
    let present;
    try {
      present = extension === undefined ? [] : values(extension.value);
    } catch (e) {
      if (e instanceof Malformed) return {result: 'malformed-der'};
      throw e;
    }
    if (!listed.every(x => present.includes(x))) return {result: `${prefix}-mismatch`};
  }
  return {shows};
}

export function selectCertificate(request, response, settings = {}) {
  const key = response?.key ?? {};              // a response that is JSON null has no key/status
  if (!keyStatuses.has(key.status)) return {result: 'key-status-invalid'};
  if (key.status === 'disabled') return {result: 'key-disabled'};
  const mode = request.certificates ?? 'single';
  assert(certificateModes.has(mode), 'request');
  const cert = response?.cert ?? {};
  const list = cert.certificates;
  if (mode === 'none') return {result: list === undefined ? 'no-certificate' : 'certificates-not-requested'};
  if (!Array.isArray(list) || list.length === 0) return {result: 'certificates-missing'};
  if (mode === 'single' && list.length !== 1) return {result: 'single-not-one'};
  if (!list.every(canonicalBase64)) return {result: 'malformed-base64'};
  const der = Buffer.from(list[0], 'base64');
  const certified = certifiedKey(der, settings);
  if (certified.result !== 'certified') return {result: certified.result};
  if (!Array.isArray(key.algo) || !key.algo.includes(certified.algo)) return {result: 'key-algo-mismatch'};
  if (cert.status !== undefined) {
    if (!certStatuses.has(cert.status)) return {result: 'cert-status-invalid'};
    if (cert.status !== 'valid') return {result: 'cert-status-not-valid'};
  }
  if (cert.serialNumber === undefined) {
    if (request.certInfo === true) return {result: 'serial-number-missing'};
  } else {
    if (typeof cert.serialNumber === 'string' && isTooLong(cert.serialNumber)) return {result: 'serial-number-over-limit'};
    const serial = hexInteger(cert.serialNumber);
    if (serial === null) return {result: 'serial-number-malformed'};
    if (serial !== integerValue(certified.cert.serialNumber)) return {result: 'serial-number-mismatch'};
  }
  const {result: contradiction, shows} = restated(cert, der, certified.cert);
  if (contradiction !== undefined) return {result: contradiction};
  const scal = Object.hasOwn(response, 'SCAL') ? response.SCAL : '1';
  if (scal !== '1' && scal !== '2') return {result: 'scal-invalid'};
  const multisign = Object.hasOwn(response, 'multisign');
  if (multisign && !(Number.isInteger(response.multisign) && response.multisign >= 1)) return {result: 'multisign-invalid'};
  if (request.certInfo === true) {
    for (const [member, , prefix] of NAMES) if (shows[member] === 'absent') return {result: `${prefix}-missing`};
  }
  return {result: 'selected', algo: certified.algo, publicKey: certified.publicKey, purpose: certified.purpose,
    certificateStatus: cert.status ?? 'unknown', hashLink: scal === '2' ? 'linked' : 'not-linked',
    multisign: multisign ? 'present' : 'absent', ...shows};
}

const newResults = ['selected', 'key-status-invalid', 'key-disabled', 'no-certificate', 'certificates-not-requested',
  'certificates-missing', 'single-not-one', 'malformed-base64', 'key-algo-mismatch', 'cert-status-invalid',
  'cert-status-not-valid', 'serial-number-missing', 'serial-number-malformed', 'serial-number-mismatch'];

// Elements are named by id from cert-key-cases.json: a base certificate or a client case. No certificate bytes are
// copied. The form "line-breaks" splits the base64 every 64 characters, which is not canonical.
export function element(ref, certKeyDoc) {
  let b64;
  if (ref.certificate) b64 = certKeyDoc.certificates[ref.certificate]?.der;
  else b64 = certKeyDoc.cases.find(c => c.id === ref.case && c.actor === 'client')?.certificate;
  assert(b64, JSON.stringify(ref));
  if (ref.form === undefined) return b64;
  assert.equal(ref.form, 'line-breaks');
  return b64.match(/.{1,64}/g).join('\n');
}

export function replayCredentialInfoCases(doc, certKeyDoc) {
  const ids = new Set();
  const passThrough = new Set(certKeyDoc.cases.filter(c => c.actor === 'client').map(c => c.expect));
  for (const c of doc.cases) {
    assert(!ids.has(c.id) && c.actor === 'client', c.id);
    ids.add(c.id);
    // issuer-dn-missing is the result of the cases that reply-names-cases.json supersedes; that corpus tests it.
    assert([...newResults, 'issuer-dn-missing'].includes(c.expect) || (passThrough.has(c.expect) && c.expect !== 'certified'), c.id);
    const response = structuredClone(c.response);
    if (response?.cert?.certificates) response.cert.certificates = response.cert.certificates.map(r => element(r, certKeyDoc));
    const got = selectCertificate(c.request, response);
    assert.equal(got.result, c.expect, c.id);
    // A selected case also compares what was selected: the certified key of the element the case names first,
    // computed here on its own, and the certificate status that the case records.
    assert.equal(c.expect === 'selected', c.selected !== undefined, c.id);
    if (c.expect === 'selected') {
      const first = certifiedKey(Buffer.from(element(c.response.cert.certificates[0], certKeyDoc), 'base64'));
      assert.equal(first.result, 'certified', c.id);
      assert.equal(got.algo, c.selected.algo, c.id);
      assert.equal(first.algo, c.selected.algo, c.id);
      assert(Buffer.isBuffer(got.publicKey) && got.publicKey.equals(first.publicKey), c.id);
      assert.equal(got.certificateStatus, c.selected.certificateStatus, c.id);
    }
  }
  for (const r of newResults) assert(doc.cases.some(c => c.expect === r), r);
  assert(doc.cases.some(c => passThrough.has(c.expect) && !newResults.includes(c.expect)), 'pass-through');
  return doc.cases.length;
}

// Replays credential-authorization-cases.json. A case adds members to the response of a case of credential-info-cases.json,
// which gives its own result without them.
export function replayCredentialAuthorizationCases(doc, infoDoc, certKeyDoc) {
  const ids = new Set();
  const responseOf = base => {
    const r = structuredClone(base.response);
    if (r.cert?.certificates) r.cert.certificates = r.cert.certificates.map(x => element(x, certKeyDoc));
    return r;
  };
  for (const c of doc.cases) {
    assert(!ids.has(c.id) && c.actor === 'client', c.id);
    ids.add(c.id);
    const base = infoDoc.cases.find(x => x.id === c.base);
    assert(base && !Object.hasOwn(base.response, 'SCAL') && !Object.hasOwn(base.response, 'multisign'), c.id);
    assert.equal(selectCertificate(base.request, responseOf(base)).result, base.expect, c.id);
    const got = selectCertificate(base.request, {...responseOf(base), ...c.members});
    assert.equal(got.result, c.expect, c.id);
    assert.equal(c.expect === 'selected', c.selected !== undefined, c.id);
    if (c.selected) assert.deepEqual({hashLink: got.hashLink, multisign: got.multisign}, c.selected, c.id);
  }
  // Values that JSON cannot write.
  const base = infoDoc.cases.find(x => x.id === 'single-one-element');
  for (const [members, expect] of [[{SCAL: new String('2')}, 'scal-invalid'], [{SCAL: undefined}, 'scal-invalid'],
    [{multisign: new Number(1)}, 'multisign-invalid'], [{multisign: Infinity}, 'multisign-invalid'], [{multisign: NaN}, 'multisign-invalid']]) {
    assert.equal(selectCertificate(base.request, {...responseOf(base), ...members}).result, expect, 'not JSON: ' + Object.keys(members)[0]);
  }
  for (const r of ['scal-invalid', 'multisign-invalid']) assert(doc.cases.some(c => c.expect === r), r);
  return doc.cases.length;
}
