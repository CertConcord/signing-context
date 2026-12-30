import assert from 'node:assert/strict';
import {checkSignedData} from './signeddata.mjs';
import {heldOf, partsOf} from './signerinfocases.mjs';

// signed-data-cases.json: the SignedData that a client assembles. A source is one of this corpus or of signer-info-cases.json. tree writes the value as
// elements: a list is an element, with its tag in hexadecimal, or an empty text for octets that only follow each other, and then its members; another item is
// a part by name, octets in hexadecimal or a number of zero octets. value is the argument itself, and characters is one character and how often it occurs. The content of a source can be written in this
// way too.
const rules = {certificate: 9, content: 24, digests: 12, form: 62, held: 6, order: 10, 'order-of-sets': 8, published: 3, signer: 6, signers: 5, text: 11, type: 6, unsupported: 17, version: 25};
const results = ['signed-data-over-limit', 'signed-data-malformed', 'signed-data-type-mismatch', 'signed-data-unsupported', 'signed-data-signer-count', 'signed-data-version-mismatch',
  'signed-data-digest-missing', 'signed-data-digest-parameters', 'signed-data-content-type-mismatch', 'signed-data-content-mismatch', 'signed-data-certificate-missing', 'signed-data-consistent'];

function element(tag, content) {
  const n = content.length;
  assert(n < 0x1000000);
  return Buffer.concat([Buffer.from(n < 0x80 ? [tag, n] : n < 0x100 ? [tag, 0x81, n] : n < 0x10000 ? [tag, 0x82, n >> 8, n & 0xff] : [tag, 0x83, n >> 16, n >> 8 & 0xff, n & 0xff]), content]);
}

const identifier = hex => element(0x06, Buffer.from(hex, 'hex'));
function pieces(source, certificate) {
  const parts = partsOf(source), signer = (version, sid) => element(0x30, Buffer.concat([version, sid, parts.digest, parts.attributes ?? Buffer.alloc(0), parts.algorithm, parts.signature]));
  return {...parts, signerInfo: signer(parts.version1, parts.issuerSerial), signerInfoByKey: signer(parts.version3, parts.keyIdentifier), signedDataType: identifier('2a864886f70d010702'),
    contentType: identifier(source.cms.contentType === '1.2.840.113549.1.7.1' ? '2a864886f70d010701' : '2a864886f70d0109100104'), content: element(0x04, Buffer.from(source.cms.content, 'base64')), certificate};
}

function octets(tree, parts) {
  if (typeof tree === 'number') return Buffer.alloc(tree);
  if (typeof tree === 'string') return Object.hasOwn(parts, tree) ? parts[tree] : Buffer.from(tree, 'hex');
  const [tag, ...members] = tree, content = Buffer.concat(members.map(x => octets(x, parts)));
  return tag === '' ? content : element(parseInt(tag, 16), content);
}

// The source of a case and the value that it gives to the check.
export function signedDataValue(doc, docs) {
  const plain = x => ({...x, cms: {...x.cms, content: Array.isArray(x.cms.content) ? x.cms.content[0].repeat(x.cms.content[1]) : x.cms.content}});
  const sources = {...docs.signerInfo.sources, ...Object.fromEntries(Object.entries(doc.sources).map(([k, x]) => [k, plain(x)]))};
  return c => {
    const source = sources[c.source], {tree, value, characters} = c.signedData, certificate = Buffer.from(docs.certKey.certificates['rfc9881-c3-' + source.set].der, 'base64');
    return {source, value: tree ? octets(tree, pieces(source, certificate)).toString('base64') : characters ? characters[0].repeat(characters[1]) : value};
  };
}

export function signedDataCall(doc, docs) {
  const build = signedDataValue(doc, docs);
  return (c, ...returned) => {
    const {source, value} = build(c);
    return checkSignedData(heldOf(source, c.held, docs), value, ...returned);
  };
}

export function replaySignedDataCases(doc, docs) {
  const ids = new Set(), inputs = new Set(), run = signedDataCall(doc, docs);
  for (const name of Object.keys(doc.sources)) assert(!Object.hasOwn(docs.signerInfo.sources, name), name);
  for (const c of doc.cases) {
    const {id, rule, expect, report, ...rest} = c, key = JSON.stringify(rest);
    assert(!ids.has(id) && Object.hasOwn(rules, rule), id);
    ids.add(id);
    assert(!inputs.has(key), id + ' has the input of another case');
    inputs.add(key);
    assert.equal(expect === 'signed-data-consistent', report !== undefined, id);
    assert.deepEqual(run(c), {result: expect, ...report, ...(report && {returnedSignature: 'not-compared'})}, `${id} (${rule})`);
  }
  for (const [rule, n] of Object.entries(rules)) assert.equal(doc.cases.filter(c => c.rule === rule).length, n, rule);
  for (const result of results) assert(doc.cases.some(c => c.expect === result), result);
  return ids.size;
}
