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
