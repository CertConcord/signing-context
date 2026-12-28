// DER primitives shared by the certificate readers. This module imports nothing, so every reader can be loaded
// first.
export class Malformed extends Error {}
const need = (condition, why) => {if (!condition) throw new Malformed(why);};

// One DER TLV at off within [off, end): low tag numbers only, no tag 0 in either form, definite minimal lengths, no overrun.
// X.680 section 8.4 reserves universal tag 0 for the encoding rules, so no type has it, and BER uses it only to end an indefinite
// length (X.690 section 8.1.5), which DER does not have (section 10.1). A length has at most two octets after the first one, unless the caller
// allows more.
export function tlv(buf, off, end, octets = 2) {
  need(off + 2 <= end, 'truncated');
  const tag = buf[off];
  need((tag & 0x1f) !== 0x1f, 'high tag number');
  need((tag & 0xdf) !== 0, 'tag 0');
  let len = buf[off + 1];
  let hdr = 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    need(n >= 1 && n <= octets && off + 2 + n <= end, 'length form');
    len = buf.readUIntBE(off + 2, n);
    need(len >= (n === 1 ? 0x80 : 0x100 ** (n - 1)), 'non-minimal length');
    hdr += n;
  }
  need(off + hdr + len <= end, 'overrun');
  return {tag, off, start: off + hdr, end: off + hdr + len, next: off + hdr + len};
}

// The members of a constructed element, each within it.
export function members(buf, node) {
  const out = [];
  for (let off = node.start; off < node.end;) {
    const child = tlv(buf, off, node.end);
    out.push(child);
    off = child.next;
  }
  return out;
}

// Universal tags whose DER encoding is primitive: BOOLEAN, INTEGER, the strings (X.690 section 10.2), NULL,
// OBJECT IDENTIFIER, UTCTime and GeneralizedTime.
const PRIMITIVE = new Set([0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x0c, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19,
  0x1a, 0x1b, 0x1c, 0x1e]);

// The content of a DER INTEGER: at least one octet, and minimal (X.690 section 8.3).
export function integerContent(b) {
  need(b.length >= 1, 'empty INTEGER');
  need(b.length === 1 || !(b[0] === 0x00 && b[1] < 0x80 || b[0] === 0xff && b[1] >= 0x80), 'non-minimal INTEGER');
}

// The rules of the walk for one element and everything inside it. A loop over an explicit stack, so that a deep nesting from the service gives a result and not a stack overflow.
export function element(buf, root) {
  const stack = [root];
  while (stack.length) {
    const node = stack.pop();
    need((node.tag & 0xe0) !== 0x20 || !PRIMITIVE.has(node.tag & 0x1f), 'constructed form of a primitive type');
    if (node.tag === 0x06) dotted(buf.subarray(node.start, node.end));
    if (node.tag === 0x01) need(node.end - node.start === 1 && (buf[node.start] === 0x00 || buf[node.start] === 0xff), 'BOOLEAN');
    if (node.tag === 0x05) need(node.end === node.start, 'NULL');
    if (node.tag === 0x02) {
      integerContent(buf.subarray(node.start, node.end));
    }
    if (node.tag & 0x20) {
      const m = members(buf, node);
      for (let k = m.length - 1; k >= 0; k--) stack.push(m[k]);
    }
  }
}

// DER orders the members of a SET OF by their encodings, the shorter padded with zero octets (X.690 section 11.6).
function setOfOrder(buf, set) {
  const m = members(buf, set).map(x => buf.subarray(x.off, x.end));
  for (let k = 1; k < m.length; k++) {
    const a = m[k - 1], b = m[k], n = Math.max(a.length, b.length);
    need(Buffer.compare(Buffer.concat([a, Buffer.alloc(n - a.length)]), Buffer.concat([b, Buffer.alloc(n - b.length)])) <= 0,
      'SET OF order');
  }
}

// The form of a Name (RFC 5280 section 4.1.2.4): Name ::= SEQUENCE OF RelativeDistinguishedName,
// RelativeDistinguishedName ::= SET SIZE (1..MAX) OF AttributeTypeAndValue, and AttributeTypeAndValue ::= SEQUENCE
// { type OBJECT IDENTIFIER, value ANY }, with a DER type and the members of each SET OF in order (X.690 section
// 11.6). Not checked here: the value, which only has to pass element() above, whether the type is known, and a type
// repeated in one RDN. An empty Name is accepted, in the issuer, the subject and a directoryName. Returns the number of RDNs.
export function name(buf, node) {
  need(node?.tag === 0x30, 'Name');
  const rdns = members(buf, node);
  for (const rdn of rdns) {
    need(rdn.tag === 0x31, 'RelativeDistinguishedName');
    const a = members(buf, rdn);
    need(a.length >= 1, 'empty RelativeDistinguishedName');
    for (const x of a) {
      const m = x.tag === 0x30 ? members(buf, x) : [];
      need(m.length === 2 && m[0].tag === 0x06, 'AttributeTypeAndValue');
      dotted(buf.subarray(m[0].start, m[0].end));
    }
    setOfOrder(buf, rdn);
  }
  return rdns.length;
}

// The attributes [0] of a OneAsymmetricKey (RFC 5958 section 2): an implicitly tagged SET OF Attribute, where
// Attribute ::= SEQUENCE { attrType OBJECT IDENTIFIER, attrValues SET OF ANY } is the type that its module imports from
// RFC 5911. Neither SET OF has a lower bound, so both may be empty. Read as DER: every element passes element() above
// and the members of both SET OFs are in order (X.690 section 11.6). Not checked here: a type that occurs twice, which
// RFC 5958 does not forbid, whether the type is known, and whether the values are right for it, including their number
// and the order of a SET inside a value.
export function attributes(buf, node) {
  element(buf, node);
  for (const a of members(buf, node)) {
    const m = a.tag === 0x30 ? members(buf, a) : [];
    need(m.length === 2 && m[0].tag === 0x06 && m[1].tag === 0x31, 'Attribute');
    setOfOrder(buf, m[1]);
  }
  setOfOrder(buf, node);
}

// Walks every element of a certificate. Extension values and BIT STRING contents are opaque octets here. Checked:
// each length is minimal, each element fits its parent and none has universal tag 0 (tlv); an INTEGER has at least one octet and is minimal
// (section 8.3.2); an OBJECT IDENTIFIER is DER (section 8.19), so an extension is not hidden under another encoding of
// its identifier; a BOOLEAN is the one octet 0x00 or 0xff (sections 8.2.1 and 11.1); a NULL is empty (section 8.8); a
// universal string, INTEGER, BOOLEAN, OBJECT IDENTIFIER, NULL or time is primitive; and the issuer and subject have
// the form of a Name. The form of the times (section 11.8) is left to the validity checks,
// and the character content of names is not checked.
export function walkCertificate(der) {
  const top = tlv(der, 0, der.length);
  need(top.tag === 0x30 && top.next === der.length, 'trailing bytes');
  element(der, top);
  const [tbs] = members(der, top);
  if (tbs?.tag !== 0x30) return;
  const t = members(der, tbs), i = t[0]?.tag === 0xa0 ? 1 : 0;
  name(der, t[i + 2]);
  name(der, t[i + 4]);
}

// A DER OBJECT IDENTIFIER in dotted form: at least one content octet, no subidentifier that starts with 0x80, and a
// last octet that ends a subidentifier (X.690 section 8.19).
export function dotted(bytes) {
  need(bytes.length >= 1 && (bytes.at(-1) & 0x80) === 0, 'object identifier');
  const arcs = [];
  for (let start = 0, end; start < bytes.length; start = end) {
    need(bytes[start] !== 0x80, 'object identifier');
    for (end = start + 1; bytes[end - 1] & 0x80;) end++;
    const v = base128(bytes.subarray(start, end));
    if (start > 0) arcs.push(v);
    else arcs.push(v < 80n ? v / 40n : 2n, v < 80n ? v % 40n : v - 80n);
  }
  return arcs.join('.');
}
// The number whose digits are the low seven bits of each octet. The bits are put together in octets first, because adding the digits to a BigInt one after
// the other copies the whole number each time. Up to seven digits have 49 bits and fit a Number.
function base128(digits) {
  if (digits.length < 8) return BigInt(digits.reduce((n, x) => n * 128 + (x & 0x7f), 0));
  const out = Buffer.alloc(Math.ceil(digits.length * 7 / 8));
  let bits = 0, held = 0, at = out.length;
  for (let k = digits.length - 1; k >= 0; k--) {
    held |= (digits[k] & 0x7f) << bits;
    bits += 7;
    if (bits < 8) continue;
    out[--at] = held & 0xff;
    held >>= 8;
    bits -= 8;
  }
  if (bits > 0) out[--at] = held;
  return BigInt('0x' + out.toString('hex'));
}
