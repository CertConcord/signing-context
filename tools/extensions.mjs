import {Malformed, dotted, element, integerContent, name, tlv} from './der.mjs';

// Readers of the certificate extensions that this component recognizes, shared by certkey.mjs and chain.mjs. Each
// reader takes the DER buffer and the extnValue OCTET STRING node and throws Malformed when the value breaks the
// rules that its comment gives.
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
function readExtensions(der, list) {
  return kids(der, list).map(x => {
    need(x.tag === 0x30, 'extension');
    const p = kids(der, x);
    need(p.length >= 2 && p.length <= 3 && p[0].tag === 0x06 && p.at(-1).tag === 0x04, 'extension');
    if (p.length === 3) need(p[1].tag === 0x01 && p[1].end - p[1].start === 1 && der[p[1].start] === 0xff, 'critical DEFAULT FALSE');
    return {id: body(der, p[0]).toString('hex'), critical: p.length === 3, value: p.at(-1)};
  });
}

// The extensions of a certificate from the members of its tbsCertificate, or none. RFC 5280 section 4.1: version [0]
// EXPLICIT DEFAULT v1 comes first, and after subjectPublicKeyInfo come only issuerUniqueID [1] and subjectUniqueID [2],
// IMPLICIT BIT STRINGs and so primitive, and extensions [3] EXPLICIT, each at most once and in this order. DER omits
// version 1. Unique identifiers need version 2 or 3, extensions need version 3 (section 4.1.2.1), and the extension
// list is not empty. Not checked: the content of a unique identifier, and that a certificate has version 3.
export function certificateExtensions(der, t) {
  const i = t[0]?.tag === 0xa0 ? 1 : 0;
  let version = 1;
  if (i === 1) {
    const v = kids(der, t[0]);
    need(v.length === 1 && v[0].tag === 0x02, 'version');
    const b = body(der, v[0]);
    need(b.length === 1 && (b[0] === 1 || b[0] === 2), 'version value');
    version = b[0] + 1;
  }
  const tail = t.slice(i + 6);
  let k = 0;
  if (tail[k]?.tag === 0x81) k++;
  if (tail[k]?.tag === 0x82) k++;
  need(k === 0 || version >= 2, 'unique identifier in version 1');
  const field = tail[k]?.tag === 0xa3 ? tail[k++] : null;
  need(k === tail.length, 'fields after subjectPublicKeyInfo');
  if (field === null) return [];
  need(version === 3, 'extensions without version 3');
  const [list, ...rest] = kids(der, field);
  need(list?.tag === 0x30 && rest.length === 0, 'extensions');
  const extensions = readExtensions(der, list);
  need(extensions.length >= 1, 'empty Extensions');
  return extensions;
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
// authorityCertIssuer [1] IMPLICIT GeneralNames is read with generalNames. authorityCertSerialNumber [2] is an IMPLICIT INTEGER, which
// the certificate walk does not see by its tag, so its content is checked here. Its length is not.
export function authorityKeyIdValue(der, value) {
  const p = kids(der, only(der, value, 0x30, 'AKI'));
  let k = 0, keyId = null, issuerNames = null, serial = null;
  if (p[k]?.tag === 0x80) keyId = body(der, p[k++]);
  if (p[k]?.tag === 0xa1) generalNames(der, issuerNames = p[k++]);
  if (p[k]?.tag === 0x82) integerContent(serial = body(der, p[k++]));
  need(k === p.length, 'AKI fields');
  need((issuerNames === null) === (serial === null), 'AKI issuer and serial');
  return {keyId, serial};
}

// GeneralNames ::= SEQUENCE SIZE (1..MAX) OF GeneralName (RFC 5280 section 4.2.1.6). Each GeneralName is a context
// tag [0] to [8] in the form that DER gives its choice: otherName [0], x400Address [3], directoryName [4] and
// ediPartyName [5] are constructed; rfc822Name [1], dNSName [2], uniformResourceIdentifier [6], iPAddress [7] and
// registeredID [8] are primitive. The rules of the certificate walk apply inside a constructed name. OtherName ::=
// SEQUENCE { type-id OBJECT IDENTIFIER, value [0] EXPLICIT ANY }: exactly a DER OBJECT IDENTIFIER and a constructed
// [0] that holds one element. directoryName holds exactly one Name, which may be empty, in
// the form that der.mjs name() checks, and registeredID is a DER OBJECT IDENTIFIER.
// rfc822Name, dNSName and uniformResourceIdentifier are IA5Strings, so no octet is above 0x7f.
// Not checked, beyond the rules of the walk: the attribute values of a directoryName, the value of an otherName, and the inside of
// x400Address and ediPartyName. No name is compared with anything.
const CONSTRUCTED_NAMES = new Set([0, 3, 4, 5]);
export function generalNames(der, node) {
  const p = kids(der, node);
  need(p.length >= 1, 'empty GeneralNames');
  for (const n of p) generalName(der, n);
  return p.length;
}
function generalName(der, n) {
  const choice = n.tag & 0x1f;
  need((n.tag & 0xc0) === 0x80 && choice <= 8, 'GeneralName');
  need((n.tag & 0x20) === 0x20 === CONSTRUCTED_NAMES.has(choice), 'GeneralName form');
  if (n.tag & 0x20) element(der, n);
  if (choice === 0) {
    const m = kids(der, n);
    need(m.length === 2 && m[0].tag === 0x06 && m[1].tag === 0xa0, 'otherName');
    dotted(body(der, m[0]));
    need(kids(der, m[1]).length === 1, 'otherName value');
  }
  if (choice === 4) {
    const m = kids(der, n);
    need(m.length === 1, 'directoryName');
    name(der, m[0]);
  }
  if (choice === 8) dotted(body(der, n));
  if (choice === 1 || choice === 2 || choice === 6) need(body(der, n).every(x => x < 0x80), 'IA5String');
}

// SubjectAltName ::= GeneralNames. Its names also have the rules that RFC 5280 section 4.2.1.6 states itself: a string name is not empty, a
// dNSName is not one space, a uniformResourceIdentifier has a scheme and a scheme-specific part, an rfc822Name is a Mailbox with no phrase
// before it, no comment after it and no "<" and ">" around it, and an iPAddress has 4 or 16 octets. An rfc822Name is divided at its last "@",
// since a quoted local part may contain one. No dNSName or uniformResourceIdentifier has a control character, or the latter a space, and
// no rfc822Name has 0x00; programs can cut or show such a name in different ways. The full syntax of these names (RFC 1034, RFC 5321, RFC 3986) is not checked.
export function generalNamesValue(der, value) {
  const list = only(der, value, 0x30, 'subjectAltName');
  generalNames(der, list);
  for (const n of kids(der, list)) {
    const b = body(der, n), choice = n.tag & 0x1f;
    if (choice === 1) {
      const at = b.lastIndexOf(0x40);
      need(at > 0 && at < b.length - 1, 'rfc822Name');
      need(b[0] !== 0x3c && b.at(-1) !== 0x3e && b.at(-1) !== 0x29 && !b.includes(0), 'rfc822Name');
    }
    if (choice === 2) need(b.length >= 1 && b.every(x => x >= 0x20 && x !== 0x7f) && !(b.length === 1 && b[0] === 0x20), 'dNSName');
    if (choice === 6) need(b.every(x => x > 0x20 && x !== 0x7f) && /^[A-Za-z][A-Za-z0-9+.-]*:./.test(b.toString('latin1')), 'uniformResourceIdentifier');
    if (choice === 7) need(b.length === 4 || b.length === 16, 'iPAddress');
  }
}

// noRevAvail (RFC 9608 section 2) says that the CA will publish no revocation information for the certificate. Its value is a DER NULL. Section 3
// does not allow it beside CRL Distribution Points, Freshest CRL or an id-ad-ocsp accessMethod in Authority Information Access, nor in a
// certificate with cA true, and has the relying party consider a certificate with one of these invalid. The first two count by their presence;
// their values are not read. The value of Authority Information Access is read, and only beside noRevAvail:
// AuthorityInfoAccessSyntax ::= SEQUENCE SIZE (1..MAX) OF AccessDescription; AccessDescription ::= SEQUENCE { accessMethod OBJECT IDENTIFIER,
// accessLocation GeneralName } (RFC 5280 section 4.2.2.1).
// Returns null without noRevAvail, and otherwise whether one of these three points to revocation information.
export const NO_REV_AVAIL = '551d38';
const CRL_DISTRIBUTION_POINTS = '551d1f', FRESHEST_CRL = '551d2e', AUTHORITY_INFO_ACCESS = '2b06010505070101', OCSP = '2b06010505073001';
export function revocationPointers(der, extensions) {
  const own = extensions.filter(x => x.id === NO_REV_AVAIL);
  if (own.length === 0) return null;
  for (const x of own) need(body(der, x.value).equals(Buffer.from([0x05, 0x00])), 'noRevAvail');
  const methods = extensions.filter(x => x.id === AUTHORITY_INFO_ACCESS).flatMap(x => accessMethods(der, x.value));
  return methods.includes(OCSP) || extensions.some(x => x.id === CRL_DISTRIBUTION_POINTS || x.id === FRESHEST_CRL);
}
function accessMethods(der, value) {
  const list = kids(der, only(der, value, 0x30, 'authorityInfoAccess'));
  need(list.length >= 1, 'empty authorityInfoAccess');
  return list.map(d => {
    need(d.tag === 0x30, 'AccessDescription');
    const [method, location, ...rest] = kids(der, d);
    need(method?.tag === 0x06 && location !== undefined && rest.length === 0, 'AccessDescription');
    dotted(body(der, method));
    generalName(der, location);
    return body(der, method).toString('hex');
  });
}

// QCStatements ::= SEQUENCE OF QCStatement; QCStatement ::= SEQUENCE { statementId OBJECT IDENTIFIER, statementInfo ANY OPTIONAL } (RFC 3739
// section 3.2.6). The values are each statementId and, for QcType (EN 319 412-5), each OBJECT IDENTIFIER of its information, which is a
// SEQUENCE of them. Other information is not read. Each of these functions takes the value of the extension alone.
export const QC_STATEMENTS = '2b06010505070103', CERTIFICATE_POLICIES = '551d20';
const QC_TYPE = '0.4.0.1862.1.6';
const listOf = der => kids(der, only(der, {start: 0, end: der.length}, 0x30, 'SEQUENCE'));
const identifier = (der, n) => {need(n?.tag === 0x06, 'OBJECT IDENTIFIER'); return dotted(body(der, n));};
export function qcStatementValues(der) {
  return listOf(der).flatMap(s => {
    const m = s.tag === 0x30 ? kids(der, s) : [];
    need(m.length <= 2, 'QCStatement');
    const id = identifier(der, m[0]);
    if (id !== QC_TYPE) return [id];
    need(m[1]?.tag === 0x30, 'QcType');
    return [id, ...kids(der, m[1]).map(n => identifier(der, n))];
  });
}

// certificatePolicies ::= SEQUENCE SIZE (1..MAX) OF PolicyInformation; PolicyInformation ::= SEQUENCE { policyIdentifier OBJECT IDENTIFIER,
// policyQualifiers SEQUENCE SIZE (1..MAX) OF PolicyQualifierInfo OPTIONAL } (RFC 5280 section 4.2.1.4). The qualifiers are not read.
export function policyValues(der) {
  const list = listOf(der);
  need(list.length >= 1, 'empty certificatePolicies');
  return list.map(p => {
    const m = p.tag === 0x30 ? kids(der, p) : [];
    need(m.length === 1 || m.length === 2 && m[1].tag === 0x30, 'PolicyInformation');
    return identifier(der, m[0]);
  });
}

// PrivateKeyUsagePeriod ::= SEQUENCE { notBefore [0] GeneralizedTime OPTIONAL, notAfter [1] GeneralizedTime OPTIONAL }, both with implicit tags and
// at least one of them present (RFC 5280 Appendix A). Returns the text of each, or null for an absent one. The caller reads the times.
export const PRIVATE_KEY_USAGE_PERIOD = '551d10';
export function privateKeyPeriodValue(der, value) {
  const members = kids(der, only(der, value, 0x30, 'privateKeyUsagePeriod'));
  need(members.length >= 1, 'empty privateKeyUsagePeriod');
  const [notBefore, notAfter] = [0x80, 0x81].map(tag => members[0]?.tag === tag ? body(der, members.shift()).toString('latin1') : null);
  need(members.length === 0, 'privateKeyUsagePeriod member');
  return {notBefore, notAfter};
}

// Whether the value of a serial number, given as the content of its INTEGER, has at most 20 octets (RFC 5280 section 4.1.2.2). The 00 in
// front of a positive value with its highest bit set is not part of the value.
export const serialNumberFits = b => b.length <= (b[0] === 0x00 ? 21 : 20);
