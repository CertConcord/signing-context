import {Malformed} from './der.mjs';

// A reader of the CBOR (RFC 8949) that an attestation object, a COSE_Key and the extensions of authenticator data use. It reads unsigned and negative
// integers that are safe integers, byte strings, text strings in UTF-8 (a U+FEFF is kept), arrays, maps whose keys are integers or texts, false, true
// and null. Every integer and length is definite and written
// in its shortest form. A map with the same key twice is refused. Tags, floating-point numbers and other simple values are refused, and so is nesting of more
// than eight levels. The order of the keys of a map is not judged.
const need = (condition, why) => {if (!condition) throw new Malformed(why);};
const utf8 = new TextDecoder('utf-8', {fatal: true, ignoreBOM: true});

function item(buf, off, depth) {
  need(depth <= 8, 'depth');
  need(off < buf.length, 'truncated');
  const major = buf[off] >> 5, info = buf[off] & 0x1f;
  let value = info, at = off + 1;
  if (info >= 24) {
    need(info <= 27, 'indefinite or reserved length');
    const size = 2 ** (info - 24);
    need(at + size <= buf.length, 'truncated');
    value = 0;
    for (let i = 0; i < size; i++) value = value * 256 + buf[at + i];
    at += size;
    need(value >= (size === 1 ? 24 : 256 ** (size / 2)), 'not the shortest form');
    need(Number.isSafeInteger(value), 'integer out of range');
  }
  if (major === 0) return {value, next: at};
  if (major === 1) {
    need(Number.isSafeInteger(-1 - value), 'integer out of range');
    return {value: -1 - value, next: at};
  }
  if (major === 2 || major === 3) {
    need(value <= buf.length - at, 'truncated');
    const octets = buf.subarray(at, at + value);
    if (major === 2) return {value: octets, next: at + value};
    try {return {value: utf8.decode(octets), next: at + value};} catch {need(false, 'text');}
  }
  if (major === 4 || major === 5) {
    // Each member takes an octet at least, so a count above what is left is refused before the loop.
    need(value <= buf.length - at, 'truncated');
    if (major === 4) {
      const list = [];
      for (let i = 0; i < value; i++) {
        const member = item(buf, at, depth + 1);
        list.push(member.value);
        at = member.next;
      }
      return {value: list, next: at};
    }
    const map = new Map();
    for (let i = 0; i < value; i++) {
      const key = item(buf, at, depth + 1);
      need(typeof key.value === 'number' || typeof key.value === 'string', 'map key');
      need(!map.has(key.value), 'repeated map key');
      const member = item(buf, key.next, depth + 1);
      map.set(key.value, member.value);
      at = member.next;
    }
    return {value: map, next: at};
  }
  need(major === 7 && info >= 20 && info <= 22, 'tag, float or simple value');
  return {value: [false, true, null][info - 20], next: at};
}

// The item that starts at off, and the offset after it.
export const cborItem = (buf, off) => item(buf, off, 1);
