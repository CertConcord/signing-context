import assert from 'node:assert/strict';
import {parseCertificate} from './certkey.mjs';
import {selectCertificate} from './credinfo.mjs';
import {readCredentialList} from './credlist.mjs';
import {members, tlv} from './der.mjs';
import {compareName, rdnsOf} from './names.mjs';

// Replays reply-limit-cases.json: replies that take much time or depth to read. Large inputs are written in the corpus as a piece and a count.
// compared is the number of pairs of values that the comparison of the names searches, so no case depends on a time.
const rules = ['equal', 'difference', 'undecided', 'partner', 'text', 'order', 'entry'];
const results = ['serial-number', 'issuer-dn', 'subject-dn', 'qc-statements', 'policy'].map(p => p + '-over-limit');
const restated = ['issuerDN', 'subjectDN', 'qcStatements', 'policy'];
const repeated = pieces => pieces.map(([piece, n]) => piece.repeat(n)).join('');
const whole = x => typeof x === 'string' ? x : repeated(x);
const element = (tag, content) => {
  const n = content.length;
  return Buffer.concat([Buffer.from(n < 0x80 ? [tag, n] : n < 0x100 ? [tag, 0x81, n] : [tag, 0x82, n >> 8, n & 0xff]), content]);
};
const oid = dotted => {
  const [a, b, ...rest] = dotted.split('.').map(Number);
  return element(0x06, Buffer.from([40 * a + b, ...rest].flatMap(n => {const out = [n & 0x7f]; while (n >>= 7) out.unshift(n & 0x7f | 0x80); return out;})));
};
// A Name from [type, tag, content, how often] of each value. The values of an RDN are put in the order of DER; none is the start of another.
const nameOf = rdns => element(0x30, Buffer.concat(rdns.map(rdn => element(0x31, Buffer.concat(rdn.flatMap(([type, tag, hex, n]) =>
  Array(n).fill(element(0x30, Buffer.concat([oid(type), element(tag, Buffer.from(whole(hex), 'hex'))]))) ).sort(Buffer.compare))))));
// The certificate with other names. Its signature is not valid, and nothing here checks it.
export function withNames(der, issuer, subject) {
  const [tbs, ...rest] = members(der, tlv(der, 0, der.length)), raw = x => der.subarray(x.off, x.end), fields = members(der, tbs).map(raw);
  [fields[3], fields[5]] = [nameOf(issuer), nameOf(subject)];
  return element(0x30, Buffer.concat([element(0x30, Buffer.concat(fields)), ...rest.map(raw)]));
}
const at = (path, o) => path.reduce((x, k) => x?.[k], o);

export function replayReplyLimitCases(doc, certKeyDoc) {
  const ids = new Set(), base = Buffer.from(certKeyDoc.certificates[doc.certificate].der, 'base64'), {algo, serialNumber} = doc;
  const response = c => {
    const {issuer = doc.names.issuer, subject = doc.names.subject} = c.names ?? {}, texts = Object.fromEntries(Object.entries(c.text ?? {}).map(([k, rdns]) =>
      [k, rdns.map(rdn => rdn.flatMap(([part, n]) => Array(n).fill(whole(part))).join('+')).join(',')]));
    const raw = Object.fromEntries(Object.entries(c.raw ?? {}).map(([k, x]) => [k, restated.indexOf(k) > 1 ? x.map(y => Array.isArray(y) ? repeated(y) : y) : repeated(x)]));
    return {key: {status: 'enabled', algo: [algo]}, cert: {status: 'valid', certificates: [withNames(base, issuer, subject).toString('base64')], serialNumber, ...texts, ...raw}};
  };
  for (const c of doc.cases) {
    assert(!ids.has(c.id) && rules.includes(c.rule) && c.actor === (c.rule === 'entry' ? 'list' : 'client'), c.id);
    ids.add(c.id);
    if (c.actor === 'list') {
      const run = () => {
        const {key, cert} = response({}), {key: moreKey, cert: moreCert, ...more} = structuredClone(c.members);
        const entry = {credentialID: 'c', ...more, key: {...key, ...moreKey}, cert: {...cert, ...moreCert}};
        const want = structuredClone(entry), put = (o, path, value) => {if (value === 'absent') delete at(path.slice(0, -1), o)[path.at(-1)]; else at(path.slice(0, -1), o)[path.at(-1)] = value;};
        for (const [path, depth] of c.nested) put(entry, path, JSON.parse('['.repeat(depth) + ']'.repeat(depth)));
        for (const [path, value] of c.returned ?? []) put(want, path, value);
        return {entry, want, got: readCredentialList({credentialInfo: true}, {status: 200, body: {credentialIDs: ['c'], credentialInfos: [entry]}}, 'c')};
      };
      const {entry, want, got} = run();
      assert.equal(got.result, c.expect, c.id);
      if (c.expect !== 'selected') continue;
      assert.deepEqual(got.infoReply, {status: 200, body: want}, c.id);
      // What was returned does not change with the reply of the service.
      const clear = o => {for (const k of Object.keys(o)) {if (o[k] !== null && typeof o[k] === 'object' && !c.nested.some(([path]) => at(path, entry) === o[k])) clear(o[k]); delete o[k];} if (Array.isArray(o)) o.length = 0;};
      clear(entry);
      assert.deepEqual(got.infoReply, {status: 200, body: want}, c.id + ' after a change of the reply');
      continue;
    }
    const body = response(c), got = selectCertificate({}, body);
    assert.equal(got.result, c.expect, c.id);
    assert.equal(c.expect === 'selected' && c.raw?.serialNumber === undefined, c.report !== undefined, c.id);
    for (const [k, v] of Object.entries(c.report ?? {})) assert.equal(got[k], v, c.id);
    for (const [k, node] of [['issuerDN', 'issuer'], ['subjectDN', 'subject']]) {
      if (c.text?.[k] === undefined) continue;
      const der = Buffer.from(body.cert.certificates[0], 'base64');
      let compared = 0;
      const shown = compareName(body.cert[k], rdnsOf(der, parseCertificate(der)[node]), () => {compared++;});
      assert.equal(compared, c.compared, c.id + ' compared');
      assert(c.report?.[k] === shown || c.expect.endsWith('-' + shown), c.id);
    }
  }
  for (const r of rules) assert(doc.cases.some(c => c.rule === r), r);
  for (const r of results) assert(doc.cases.some(c => c.expect === r), r);
  return ids.size;
}
