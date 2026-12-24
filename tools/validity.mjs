import assert from 'node:assert/strict';
import {Malformed, tlv} from './certkey.mjs';
import {selectCertificate} from './credinfo.mjs';

// The client checks the validity of the selected certificate before it computes μ and submits a request. The checks
// run in this order, so two inputs that differ only in the time agree on every earlier result:
//   1. selection    selectCertificate; its result passes through unchanged.
//   2. dates        notBefore and notAfter of the first element under RFC 5280 section 4.1.2.5: UTCTime YYMMDDHHMMSSZ
//                   (YY of 50 or more is 19YY, else 20YY) through 2049, GeneralizedTime YYYYMMDDHHMMSSZ from 2050, a
//                   real calendar time, and second 60 refused as a rule of this profile. checkChainValidity of
//                   chain.mjs reads the CA validity periods with the same function.
//   3. CSC fields   cert/validFrom and cert/validTo of CSC API 2.2.0 section 11.6: GeneralizedTime strings for the same
//                   instants; REQUIRED when certInfo is true.
//   4. clock        the trusted current time in whole seconds since 1970 (the caller drops a fraction, because notAfter
//                   includes its whole second); notBefore through notAfter, inclusive.
// The check is made before submission. With asynchronous operation the service can sign later, also after notAfter,
// so this check does not establish the time of the signature.
const leap = y => y % 4 === 0 && (y % 100 !== 0 || y % 400 === 0);
const daysIn = (y, m) => [31, leap(y) ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][m - 1];

// Seconds since 1970 for YYYY MM DD hh mm ss, or null when the fields are not a real calendar time.
function instant(y, mo, d, h, mi, s) {
  if (mo < 1 || mo > 12 || d < 1 || d > daysIn(y, mo) || h > 23 || mi > 59 || s > 59) return null;
  // Date.UTC maps years 0 to 99 to 1900 to 1999; setUTCFullYear takes the year literally.
  const t = new Date(0);
  t.setUTCFullYear(y, mo - 1, d);
  t.setUTCHours(h, mi, s, 0);
  return t.getTime() / 1000;
}
const digits = (s, re) => re.test(s) ? s.slice(0, -1).match(/../g).map(Number) : null;

function generalized(s) {
  const f = typeof s === 'string' ? digits(s, /^\d{14}Z$/) : null;
  if (!f) return null;
  return instant(f[0] * 100 + f[1], f[2], f[3], f[4], f[5], f[6]);
}

// A certificate Time: UTCTime (0x17) for years through 2049, GeneralizedTime (0x18) for 2050 and later.
function certTime(der, node) {
  const s = der.subarray(node.start, node.end).toString('latin1');
  if (node.tag === 0x17) {
    const f = digits(s, /^\d{12}Z$/);
    if (!f) return null;
    return instant(f[0] >= 50 ? 1900 + f[0] : 2000 + f[0], f[1], f[2], f[3], f[4], f[5]);
  }
  if (node.tag === 0x18) {
    const t = generalized(s);
    if (t === null || Number(s.slice(0, 4)) < 2050) return null;
    return t;
  }
  return null;
}

function kids(buf, node) {
  const out = [];
  for (let off = node.start; off < node.end;) {
    const child = tlv(buf, off, node.end);
    out.push(child);
    off = child.next;
  }
  return out;
}

export function certificateValidity(der) {
  try {
    const top = tlv(der, 0, der.length);
    const [tbs] = kids(der, top);
    const t = kids(der, tbs);
    const i = t[0]?.tag === 0xa0 ? 1 : 0;
    const validity = t[i + 3];
    if (validity?.tag !== 0x30) return null;
    const times = kids(der, validity);
    if (times.length !== 2) return null;
    const [notBefore, notAfter] = times.map(n => certTime(der, n));
    return notBefore === null || notAfter === null ? null : {notBefore, notAfter};
  } catch (e) {
    if (e instanceof Malformed) return null;
    throw e;
  }
}

export function checkValidity(request, response, now, settings = {}) {
  const selected = selectCertificate(request, response, settings);
  if (selected.result !== 'selected') return {result: selected.result};
  const v = certificateValidity(Buffer.from(response.cert.certificates[0], 'base64'));
  if (v === null) return {result: 'validity-malformed'};
  if (v.notBefore > v.notAfter) return {result: 'validity-period-empty'};
  for (const [field, at] of [['validFrom', v.notBefore], ['validTo', v.notAfter]]) {
    const value = response.cert[field];
    if (value === undefined) {
      if (request.certInfo === true) return {result: 'validity-missing'};
      continue;
    }
    const t = generalized(value);
    if (t === null) return {result: 'validity-field-malformed'};
    if (t !== at) return {result: 'validity-mismatch'};
  }
  if (!Number.isSafeInteger(now) || now < 0) return {result: 'time-unavailable'};
  if (now < v.notBefore) return {result: 'certificate-not-yet-valid'};
  if (now > v.notAfter) return {result: 'certificate-expired'};
  return {result: 'valid', notBefore: v.notBefore, notAfter: v.notAfter, algo: selected.algo, publicKey: selected.publicKey};
}

const results = ['valid', 'validity-malformed', 'validity-period-empty', 'validity-missing', 'validity-field-malformed',
  'validity-mismatch', 'time-unavailable', 'certificate-not-yet-valid', 'certificate-expired'];

// Elements name a certificate of cert-key-cases.json, or a variant of this corpus with a changed Validity.
export function replayValidityCases(doc, certKeyDoc) {
  const variants = new Map(Object.entries(doc.certificates));
  for (const [id, v] of variants) {
    const base = Buffer.from(certKeyDoc.certificates[v.base].der, 'base64');
    const der = Buffer.from(v.der, 'base64');
    assert(der.toString('base64') === v.der && !der.equals(base) && typeof v.changed === 'string', id);
  }
  const element = ref => ref.certificate ? certKeyDoc.certificates[ref.certificate].der : variants.get(ref.variant).der;
  const ids = new Set();
  for (const c of doc.cases) {
    assert(!ids.has(c.id) && c.actor === 'client', c.id);
    ids.add(c.id);
    const response = structuredClone(c.response);
    if (response?.cert?.certificates) response.cert.certificates = response.cert.certificates.map(element);
    const got = checkValidity(c.request, response, c.now);
    assert.equal(got.result, c.expect, c.id);
    assert.equal(c.expect === 'valid', c.valid !== undefined, c.id);
    if (c.expect === 'valid') assert(got.notBefore === c.valid.notBefore && got.notAfter === c.valid.notAfter, c.id);
  }
  for (const r of results) assert(doc.cases.some(c => c.expect === r), r);
  assert(doc.cases.some(c => !results.includes(c.expect)), 'pass-through');
  return doc.cases.length;
}
