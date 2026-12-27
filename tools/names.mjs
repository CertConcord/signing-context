import {dotted, members} from './der.mjs';

// A distinguished name written as a string (RFC 4514), compared with the Name of a certificate. The string is read into a name and the two
// names are compared; the name of the certificate is not written as a string, because RFC 4514 allows more than one string for it.
// The nine short names that RFC 4514 section 3 requires a reader to know. The case of a short name does not count (RFC 4512 section 1.4).
const SHORT = new Map(Object.entries({cn: '2.5.4.3', l: '2.5.4.7', st: '2.5.4.8', o: '2.5.4.10', ou: '2.5.4.11', c: '2.5.4.6', street: '2.5.4.9',
  dc: '0.9.2342.19200300.100.1.25', uid: '0.9.2342.19200300.100.1.1'}));
// attributeTypeAndValue of RFC 4514 section 3: descr or numericoid (RFC 4512 section 1.4), "=", and a hexstring or a string.
const AVA = /([A-Za-z][A-Za-z0-9-]*|(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*))+)=(?:#((?:[0-9A-Fa-f]{2})+)|((?:[^\0"+,;<>\\]|\\(?:[\\"+,;<> #=]|[0-9A-Fa-f]{2}))*))/y;
const PAIR = /(\\(?:[\\"+,;<> #=]|[0-9A-Fa-f]{2}))/;

// The octets of a string value, or null when it starts with a space or "#" or ends with a space that is not escaped.
function octets(raw) {
  const parts = raw.split(PAIR);           // a pair is at each odd index
  if (/^[ #]/.test(parts[0]) || parts.at(-1).endsWith(' ')) return null;
  return Buffer.concat(parts.map((s, k) => k % 2 === 1 && s.length === 3 ? Buffer.from(s.slice(1), 'hex') : Buffer.from(k % 2 === 1 ? s.slice(1) : s)));
}

// The RDNs in the order of the string, or null when it is outside the grammar of RFC 4514 section 3. One other notation is read, as that
// section allows: spaces after a comma that separates two RDNs. A value that starts with a space has to escape it, so no value is changed.
function readName(text) {
  if (typeof text !== 'string' || !text.isWellFormed()) return null;
  const rdns = [];
  let at = 0, spaces = false;
  while (text !== '') {
    const rdn = [];
    do {
      AVA.lastIndex = rdn.length === 0 ? at : at + 1;
      const m = AVA.exec(text);
      if (m === null) return null;
      const [, type, hex, raw] = m, value = hex === undefined ? octets(raw) : Buffer.from(hex, 'hex');
      if (value === null) return null;
      rdn.push({type: SHORT.get(type.toLowerCase()) ?? (/^[0-9]/.test(type) ? type : null), hex: hex !== undefined, value});
      at = AVA.lastIndex;
    } while (text[at] === '+');
    rdns.push(rdn);
    if (at === text.length) break;
    if (text[at++] !== ',') return null;
    for (; text[at] === ' '; at++) spaces = true;
  }
  return {rdns, spaces};
}

// The RDNs of a Name whose form der.mjs name() has checked.
export const rdnsOf = (der, node) => members(der, node).map(rdn => members(der, rdn).map(x => {
  const [type, value] = members(der, x);
  return {type: dotted(der.subarray(type.start, type.end)), tag: value.tag, content: der.subarray(value.start, value.end), element: der.subarray(value.off, value.end)};
}));

// How a value of the string is compared with one of the certificate. A hexstring is the encoding of a value, so it is compared with the whole
// DER element. A string is compared octet for octet with the content of a UTF8String, PrintableString, IA5String, NumericString or
// VisibleString, and with the characters of a BMPString or UniversalString; neither case nor spaces are folded. A TeletexString is compared
// where its octets have one reading. A string for another type of value is not compared.
const CHARACTERS = new Set([0x0c, 0x12, 0x13, 0x16, 0x1a, 0x1c, 0x1e]), SIZE = new Map([[0x1c, 4], [0x1e, 2]]);
// The characters of a value as UTF-8, or null when it is not well formed: a UniversalString has four octets for each character and a BMPString
// two, for the Basic Multilingual Plane alone (X.690 sections 8.23.7 and 8.23.8), so a surrogate is no character in either.
function characters(x) {
  const size = SIZE.get(x.tag), out = [];
  if (size === undefined) return x.content;
  if (x.content.length % size !== 0) return null;
  for (let at = 0; at < x.content.length; at += size) {
    const c = x.content.readUIntBE(at, size);
    if (c > 0x10ffff || c >= 0xd800 && c <= 0xdfff) return null;
    out.push(String.fromCodePoint(c));
  }
  return Buffer.from(out.join(''));
}
// The characters of PrintableString have the same octets in T.61, ISO 8859-1 and ASCII, and no other octet stands for one of them in these
// tables. So a TeletexString is not compared only when it has a control octet, which can select another table, or when both sides have another
// character. In every other case the octets are equal exactly when the characters are.
const PLAIN = /^[A-Za-z0-9 '()+,\-./:=?]*$/, CONTROL = /[\x00-\x1f\x7f-\x9f]/;
function undecided(a, x) {
  if (x.tag !== 0x14) return !CHARACTERS.has(x.tag);
  const [text, value] = [a.value, x.content].map(v => v.toString('latin1'));
  return CONTROL.test(value) || !PLAIN.test(value) && !PLAIN.test(text);
}

// Whether a value of the string may be the one of the certificate: nothing shows a difference. With an unknown short name the type is not compared.
function mayBe(a, x) {
  if (a.type !== null && a.type !== x.type) return false;
  if (!a.hex && undecided(a, x)) return true;
  const value = a.hex ? x.element : characters(x);
  return value !== null && a.value.equals(value);
}

// Whether every value of the string equals one of the certificate, one to one. Values are counted by type and encoding, and what the hexstrings
// leave by type and characters, so this takes time in proportion to the number of values and has no limit.
const key = (type, value) => `${type} ${value.toString('hex')}`;
function equalRdn(a, x) {
  const elements = new Map(), texts = new Map();
  for (const v of x) {
    const k = key(v.type, v.element);
    if (elements.has(k)) elements.get(k).left++;
    else elements.set(k, {v, left: 1});
  }
  for (const p of a) {
    if (!p.hex) continue;
    const found = elements.get(key(p.type, p.value));
    if (!found || found.left === 0) return false;
    found.left--;
  }
  for (const {v, left} of elements.values()) {
    const value = undecided({value: v.content}, v) ? null : characters(v);
    if (value !== null) texts.set(key(v.type, value), (texts.get(key(v.type, value)) ?? 0) + left);
  }
  for (const p of a) {
    if (p.hex) continue;
    const k = key(p.type, p.value);
    if (!texts.get(k)) return false;
    texts.set(k, texts.get(k) - 1);
  }
  return true;
}

// Whether some value of the string cannot be compared: its short name is not known, or the certificate has a value of its type that is not
// compared with it. Two texts are enough to ask that of a value of the certificate, one within PrintableString and one outside.
const INSIDE = {value: Buffer.from('a')}, OUTSIDE = {value: Buffer.from([0xff])};
function needsSearch(a, x) {
  const typesFor = text => new Set(x.filter(v => undecided(text, v)).map(v => v.type)), inside = typesFor(INSIDE), outside = typesFor(OUTSIDE);
  return a.some(p => p.type === null || !p.hex && (PLAIN.test(p.value.toString('latin1')) ? inside : outside).has(p.type));
}

// Whether each value of the string has a value of the certificate of its own that it may be. An equal pair is not taken out first, because it can
// have the only partner of another value. This compares each value with each, so it has a limit, a rule of this profile. compared is called for
// each of these pairs.
const SEARCH_LIMIT = 16;
function pairedRdn(a, x, compared) {
  const open = a.map(p => x.map(v => {compared(); return mayBe(p, v);}));
  const owner = new Map();                 // index in x: index in a
  const place = (i, seen) => x.some((_, k) => {
    if (seen.has(k) || !open[i][k]) return false;
    seen.add(k);
    if (owner.has(k) && !place(owner.get(k), seen)) return false;
    owner.set(k, i);
    return true;
  });
  return a.every((_, i) => place(i, new Set()));
}

// equal; different; possible when no difference is shown and a value cannot be compared; or over-limit when that would need too large a search.
// RFC 4514 gives the values of an RDN no order.
function compareRdn(a, x, compared) {
  if (a.length !== x.length) return 'different';
  if (equalRdn(a, x)) return 'equal';
  if (!needsSearch(a, x)) return 'different';
  if (a.length > SEARCH_LIMIT) return 'over-limit';
  return pairedRdn(a, x, compared) ? 'possible' : 'different';
}
// The least of the RDNs. A difference that is shown decides also after an RDN above the limit.
function compareRdns(a, x, compared) {
  if (a.length !== x.length) return 'different';
  const found = new Set();
  for (const [k, rdn] of a.entries()) {
    found.add(compareRdn(rdn, x[k], compared));
    if (found.has('different')) return 'different';
  }
  return ['over-limit', 'possible'].find(r => found.has(r)) ?? 'equal';
}

// The characters of one text of the service that are read, a rule of this profile: a regular expression can fail on a text of millions. An element
// of a certificate has at most 65535 octets, and none of them needs more than six characters in a name or in a dotted identifier.
const TEXT_LIMIT = 6 * 65536;
export const isTooLong = text => text.length > TEXT_LIMIT;

// malformed; over-limit; mismatch; reversed when the RDNs agree in the opposite order; or how the two agree. A short name that is not known and a
// string for another type of value do not end the comparison: every other part is still compared.
export function compareName(text, rdns, compared = () => {}) {
  if (typeof text === 'string' && isTooLong(text)) return 'over-limit';
  const read = readName(text);
  if (read === null) return 'malformed';
  const same = compareRdns(read.rdns, rdns.toReversed(), compared);      // RFC 4514 section 2.1: the string starts with the last RDN
  if (same === 'different') return {different: 'mismatch', 'over-limit': 'over-limit'}[compareRdns(read.rdns, rdns, compared)] ?? 'reversed';
  if (same === 'over-limit') return same;
  return (same === 'equal' ? 'equal' : 'not-compared') + (read.spaces ? '-with-spaces' : '');
}
