import assert from 'node:assert/strict';
import {certifiedKey, parseCertificate} from './certkey.mjs';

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
// key/len is not compared: CSC defines it as a length in bits and does not say what that is for ML-DSA.
// The response does not prove which key signs. The returned signature is still checked under the certified key.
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
    const serial = hexInteger(cert.serialNumber);
    if (serial === null) return {result: 'serial-number-malformed'};
    if (serial !== integerValue(parseCertificate(der).serialNumber)) return {result: 'serial-number-mismatch'};
  }
  return {result: 'selected', algo: certified.algo, publicKey: certified.publicKey, purpose: certified.purpose,
    certificateStatus: cert.status ?? 'unknown'};
}

const newResults = ['selected', 'key-status-invalid', 'key-disabled', 'no-certificate', 'certificates-not-requested',
  'certificates-missing', 'single-not-one', 'malformed-base64', 'key-algo-mismatch', 'cert-status-invalid',
  'cert-status-not-valid', 'serial-number-missing', 'serial-number-malformed', 'serial-number-mismatch'];

// Elements are named by id from cert-key-cases.json: a base certificate or a client case. No certificate bytes are
// copied. The form "line-breaks" splits the base64 every 64 characters, which is not canonical.
function element(ref, certKeyDoc) {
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
    assert(newResults.includes(c.expect) || (passThrough.has(c.expect) && c.expect !== 'certified'), c.id);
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
