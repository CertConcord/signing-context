import assert from 'node:assert/strict';
import {selectCertificate} from './credinfo.mjs';
import {readCredentialList} from './credlist.mjs';

// reply-names-cases.json: the members of a credentials/info response that restate the certificate, which are its two names, its qualified
// certificate statements and its policies. Its list "superseded" names the cases of earlier corpora that ask for certInfo and have no
// names. Its list "copies" has the same cases with the two names of their certificate, and each of them has its earlier result.
const rules = ['names', 'grammar', 'spaces', 'reversed', 'difference', 'not-compared', 'wide-strings', 'teletex-and-others', 'absence', 'form', 'statements', 'statement-form',
  'statement-extension', 'policy', 'order', 'list'];
const results = ['issuer-dn', 'subject-dn'].flatMap(p => ['malformed', 'mismatch', 'reversed', 'missing'].map(x => `${p}-${x}`))
  .concat('qc-statements-malformed', 'qc-statements-mismatch', 'policy-malformed', 'policy-mismatch', 'malformed-der', 'selected');
const members = ['issuerDN', 'subjectDN', 'qcStatements', 'policy'];
const algo = ['2.16.840.1.101.3.4.3.17', '2.16.840.1.101.3.4.3.18', '2.16.840.1.101.3.4.3.19'], serialNumber = '0102030405060708090A0B0C0D0E0F1011121314';
const same = (a, b) => a.issuerDN === b?.issuerDN && a.subjectDN === b.subjectDN;

// An earlier corpus in which each listed case has the names of its copy. A case that takes its response from a case of another corpus gets
// the names there, so that case must have a copy with the same names.
export function withNames(file, doc, copies) {
  const own = new Map(copies.filter(x => x.of.file === file).map(x => [x.of.id, x])), other = (name, id) => copies.find(x => x.of.file === `${name}-cases.json` && x.of.id === id);
  const named = c => {
    const copy = own.get(c.id);
    if (copy === undefined) return c;
    own.delete(c.id);
    const {issuerDN, subjectDN, expect} = copy, names = {issuerDN, subjectDN};
    if (c.response?.cert) return {...c, response: {...c.response, cert: {...c.response.cert, ...names}}, expect};
    if (c.set) return {...c, set: [...c.set, ...Object.entries(names).map(([k, v]) => [['reply', 'body', 'credentialInfos', c.expect.entry, 'cert', k], v])], expect};
    if (c.serialNumber !== undefined) return {...c, names, expect};
    assert(same(copy, c.of === undefined || !c.members ? other('credential-info', c.base ?? c.of) : other('credential-authorization', c.of)), `${file} ${c.id} names`);
    return {...c, expect};
  };
  const next = {...doc, cases: doc.cases.map(named), ...(doc.through && {through: doc.through.map(named)})};
  assert.equal(own.size, 0, `${file} copies without a case`);
  return next;
}
// The listed cases of such a corpus.
export const copiesOf = (file, doc, copies) => withNames(file, doc, copies).cases.filter(c => copies.some(x => x.of.file === file && x.of.id === c.id));

export function replayReplyNameCases(doc, listDoc) {
  const ids = new Set(), inputs = new Set(), used = new Set();
  const response = c => {
    used.add(c.certificate);
    const cert = {status: 'valid', certificates: [doc.certificates[c.certificate].der], serialNumber, ...c.members};
    for (const k of c.omit ?? []) delete cert[k];
    return {key: {status: 'enabled', algo}, cert, ...c.top};
  };
  for (const c of doc.cases) {
    assert(!ids.has(c.id) && rules.includes(c.rule) && ['client', 'list'].includes(c.actor), c.id);
    ids.add(c.id);
    const body = response(c), input = JSON.stringify([c.actor, c.request, body]);
    assert(!inputs.has(input), c.id + ' has the input of another case');
    inputs.add(input);
    const got = c.actor === 'client' ? selectCertificate(c.request, body)
      : readCredentialList({credentialInfo: true, ...c.request}, {status: 200, body: {credentialIDs: ['c'], credentialInfos: [{credentialID: 'c', ...body}]}}, 'c');
    assert.equal(got.result, c.expect, c.id);
    assert.equal(c.expect === 'selected', c.report !== undefined, c.id);
    if (c.report) assert.deepEqual(Object.fromEntries(members.map(k => [k, got[k]])), c.report, c.id);
  }
  // Values that JSON cannot write.
  const base = doc.cases.find(c => c.id === 'names-equal');
  for (const [name, value, expect] of [['issuerDN', new String(base.members.issuerDN), 'issuer-dn-malformed'], ['subjectDN', new String(base.members.subjectDN), 'subject-dn-malformed'],
    ['qcStatements', [new String('0.4.0.1862.1.1')], 'qc-statements-malformed'], ['policy', [new String('1.2.3')], 'policy-malformed']]) {
    assert.equal(selectCertificate(base.request, response({...base, members: {...base.members, [name]: value}})).result, expect, 'not JSON: ' + name);
  }
  for (const r of rules) assert(doc.cases.some(c => c.rule === r), r);
  for (const r of results) assert(doc.cases.some(c => c.expect === r), r);
  assert.deepEqual([...used].sort(), Object.keys(doc.certificates).sort(), 'every certificate is used');
  // Each superseded case has a copy with its earlier result.
  assert.deepEqual(doc.copies.map(x => [x.of.file, x.of.id, x.expect]), doc.superseded.map(s => [s.file, s.id, s.earlier]), 'copies');
  // A case of the list "through" has no result of its own: it is listed exactly when the case that it names is.
  const listed = (file, id) => doc.superseded.some(s => s.file === file && s.id === id);
  for (const c of listDoc.through) {
    assert.equal(listed('credential-list-cases.json', c.id), listed(`credential-${c.members ? 'authorization' : 'info'}-cases.json`, c.of), c.id);
  }
  return ids.size;
}
