// DER primitives shared by the certificate readers. This module imports nothing, so every reader can be loaded
// first.
export class Malformed extends Error {}
const need = (condition, why) => {if (!condition) throw new Malformed(why);};

// One DER TLV at off within [off, end): low tag numbers only, definite minimal lengths, no overrun.
export function tlv(buf, off, end) {
  need(off + 2 <= end, 'truncated');
  const tag = buf[off];
  need((tag & 0x1f) !== 0x1f, 'high tag number');
  let len = buf[off + 1];
  let hdr = 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    need(n >= 1 && n <= 2 && off + 2 + n <= end, 'length form');
    len = n === 1 ? buf[off + 2] : buf[off + 2] << 8 | buf[off + 3];
    need(len >= (n === 1 ? 0x80 : 0x100), 'non-minimal length');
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

// A loop over an explicit stack, so that a deep nesting from the service gives a result and not a stack overflow.
function element(buf, root) {
  const stack = [root];
  while (stack.length) {
    const node = stack.pop();
    need((node.tag & 0xe0) !== 0x20 || !PRIMITIVE.has(node.tag & 0x1f), 'constructed form of a primitive type');
    if (node.tag === 0x02) {
      const n = node.end - node.start, a = buf[node.start], b = buf[node.start + 1];
      need(n >= 1, 'empty INTEGER');
      need(n === 1 || !(a === 0x00 && b < 0x80 || a === 0xff && b >= 0x80), 'non-minimal INTEGER');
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

// Walks every element of a certificate. Extension values and BIT STRING contents are opaque octets here. Checked:
// each length is minimal and each element fits its parent (tlv); an INTEGER has at least one octet and is minimal
// (section 8.3.2); a universal string, INTEGER, BOOLEAN, OBJECT IDENTIFIER, NULL or time is primitive; and the
// members of each SET OF in the issuer and subject Names are in order. The form of the times (section 11.8) is left
// to the validity checks, and the character content of names is not checked.
export function walkCertificate(der) {
  const top = tlv(der, 0, der.length);
  need(top.tag === 0x30 && top.next === der.length, 'trailing bytes');
  element(der, top);
  const [tbs] = members(der, top);
  if (tbs?.tag !== 0x30) return;
  const t = members(der, tbs), i = t[0]?.tag === 0xa0 ? 1 : 0;
  for (const name of [t[i + 2], t[i + 4]]) {
    if (name?.tag !== 0x30) continue;
    for (const rdn of members(der, name)) if (rdn.tag === 0x31) setOfOrder(der, rdn);
  }
}
