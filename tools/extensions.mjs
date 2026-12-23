import {Malformed, tlv} from './der.mjs';

// Readers of the certificate extensions that this component recognizes, shared by certkey.mjs and chain.mjs. Each
// reader takes the DER buffer and the extnValue OCTET STRING node and throws Malformed when the value is not DER of
// its RFC 5280 syntax.
export const KEY_USAGE = '551d0f', EXT_KEY_USAGE = '551d25', BASIC_CONSTRAINTS = '551d13', AKI = '551d23',
  SKI = '551d0e', SUBJECT_ALT_NAME = '551d11';
const need = (condition, why) => {if (!condition) throw new Malformed(why);};

export function kids(der, node) {
  const out = [];
  for (let off = node.start; off < node.end;) {const c = tlv(der, off, node.end); out.push(c); off = c.next;}
  return out;
}
const body = (der, node) => der.subarray(node.start, node.end);
const only = (der, value, tag, why) => {
  const n = tlv(der, value.start, value.end);
  need(n.tag === tag && n.next === value.end, why);
  return n;
};

// Extensions ::= SEQUENCE SIZE (1..MAX) OF Extension; Extension ::= SEQUENCE { extnID OBJECT IDENTIFIER,
// critical BOOLEAN DEFAULT FALSE, extnValue OCTET STRING }. In DER a DEFAULT value is omitted (RFC 5280 Appendix B),
// so critical is either absent or TRUE encoded as the single byte 0xff. Repeats are left to the caller.
export function readExtensions(der, list) {
  return kids(der, list).map(x => {
    need(x.tag === 0x30, 'extension');
    const p = kids(der, x);
    need(p.length >= 2 && p.length <= 3 && p[0].tag === 0x06 && p.at(-1).tag === 0x04, 'extension');
    if (p.length === 3) need(p[1].tag === 0x01 && p[1].end - p[1].start === 1 && der[p[1].start] === 0xff, 'critical DEFAULT FALSE');
    return {id: body(der, p[0]).toString('hex'), critical: p.length === 3, value: p.at(-1)};
  });
}

// A DER BIT STRING: an unused-bit count of 0 to 7, 0 when there is no content, and unused bits zero
// (X.690 section 11.2.1).
export function bitString(der, node) {
  const b = body(der, node);
  need(b.length >= 1 && b[0] <= 7 && (b.length > 1 || b[0] === 0), 'bit string');
  need(b.length === 1 || (b.at(-1) & ((1 << b[0]) - 1)) === 0, 'unused bits');
  return b;
}
export const bit = (b, n) => n < (b.length - 1) * 8 - b[0] && (b[1 + (n >> 3)] >> (7 - (n & 7)) & 1) === 1;

// KeyUsage ::= BIT STRING, a named bit list: in DER the trailing zero bits are omitted, so the last bit is one
// (RFC 5280 Appendix B, X.690 section 11.2.2). The empty list 03 01 00 is kept as it is.
export function keyUsageValue(der, value) {
  const b = bitString(der, only(der, value, 0x03, 'keyUsage'));
  need(b.length === 1 || (b.at(-1) >> b[0] & 1) === 1, 'keyUsage trailing zero bits');
  return b;
}

// BasicConstraints ::= SEQUENCE { cA BOOLEAN DEFAULT FALSE, pathLenConstraint INTEGER (0..MAX) OPTIONAL }
// MAX has no bound in RFC 5280: any non-negative minimal DER INTEGER is read.
export function basicConstraintsValue(der, value) {
  const p = kids(der, only(der, value, 0x30, 'basicConstraints'));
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

// SubjectKeyIdentifier ::= KeyIdentifier (OCTET STRING).
export const subjectKeyIdValue = (der, value) => body(der, only(der, value, 0x04, 'SKI'));

// AuthorityKeyIdentifier ::= SEQUENCE { keyIdentifier [0] OPTIONAL, authorityCertIssuer [1] OPTIONAL,
//   authorityCertSerialNumber [2] OPTIONAL }, with [1] and [2] both present or both absent (X.509 section 9.2.2.1).
export function authorityKeyIdValue(der, value) {
  const p = kids(der, only(der, value, 0x30, 'AKI'));
  let k = 0, keyId = null, issuerNames = null, serial = null;
  if (p[k]?.tag === 0x80) keyId = body(der, p[k++]);
  if (p[k]?.tag === 0xa1) issuerNames = p[k++];
  if (p[k]?.tag === 0x82) serial = body(der, p[k++]);
  need(k === p.length, 'AKI fields');
  need((issuerNames === null) === (serial === null), 'AKI issuer and serial');
  return {keyId, serial};
}

// SubjectAltName ::= GeneralNames ::= SEQUENCE SIZE (1..MAX) OF GeneralName, each a context tag [0] to [8]
// (RFC 5280 section 4.2.1.6). The names are read as elements only and not compared with anything.
export function generalNamesValue(der, value) {
  const p = kids(der, only(der, value, 0x30, 'subjectAltName'));
  need(p.length >= 1, 'empty subjectAltName');
  for (const n of p) need((n.tag & 0xc0) === 0x80 && (n.tag & 0x1f) <= 8, 'GeneralName');
  return p.length;
}
