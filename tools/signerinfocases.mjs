import assert from 'node:assert/strict';
import {certifiedKey} from './certkey.mjs';
import {parameterSets, verifyPure} from './mu.mjs';
import {checkSignerInfo} from './signerinfo.mjs';

// signer-info-cases.json: the SignerInfo that a client assembles. A source has the document, the member cms and the signature of a held state, and the other
// parts of a right SignerInfo. A case joins parts of its source by name, octets in hexadecimal and numbers of zero octets: members within one
// SEQUENCE, octets as they stand, and value is the argument itself. held names a change of the held state.
const rules = {'attribute-checks': 5, attributes: 8, digest: 14, form: 58, held: 6, identifier: 17, 'key-identifier': 3, order: 14, plain: 2, published: 3, signature: 6, 'signature-algorithm': 11, unsigned: 11, version: 12};
const results = ['signer-info-malformed', 'signer-version-mismatch', 'signer-identifier-mismatch', 'signer-digest-mismatch', 'signer-digest-parameters', 'signer-attributes-missing',
  'signer-attributes-unexpected', 'signer-attributes-mismatch', 'signer-signature-mismatch', 'signer-signature-parameters', 'signature-invalid', 'signer-info-consistent'];

// A DER element with a length of at most two octets.
function element(tag, content) {
  const n = content.length;
  assert(n < 0x10000);
  return Buffer.concat([Buffer.from(n < 0x80 ? [tag, n] : n < 0x100 ? [tag, 0x81, n] : [tag, 0x82, n >> 8, n & 0xff]), content]);
}

export function partsOf(source) {
  const parts = Object.fromEntries(Object.entries(source.parts).map(([k, v]) => [k, Buffer.from(v, 'hex')]));
  parts.signature = element(0x04, Buffer.from(source.signature, 'base64'));
  if (source.cms.signedAttributes) parts.attributes = Buffer.concat([Buffer.from([0xa0]), Buffer.from(source.document, 'hex').subarray(1)]);
  return parts;
}

export function argument(source, {members, octets, value}) {
  if (value !== undefined) return value;
  const parts = partsOf(source), join = list => Buffer.concat(list.map(x => typeof x === 'number' ? Buffer.alloc(x) : parts[x] ?? Buffer.from(x, 'hex')));
  return (members ? element(0x30, join(members)) : join(octets)).toString('base64');
}

// The last octet of the certificate's key identifier is changed, or its extension gets another identifier, by which this component does not know it.
function certificateOf(der, change) {
  const at = der.indexOf(Buffer.from('0603551d0e0416', 'hex')), out = Buffer.from(der);
  assert(at > 0);
  if (change === 'without-key-identifier') out[at + 4] = 0x09;
  if (change === 'other-key-identifier') out[at + 28] ^= 1;
  return out;
}

// The held state of a source, with a change by name.
export function heldOf(source, change, docs) {
  const {held} = structuredClone(docs.result.cases.find(x => x.id === 'accepted-' + source.set)), cms = structuredClone(source.cms);
  held.response.cert.certificates = held.response.cert.certificates.map(x => certificateOf(Buffer.from(docs.certKey.certificates[x.certificate].der, 'base64'), change).toString('base64'));
  if (change === 'other-content') cms.content = Buffer.concat([Buffer.from(cms.content, 'base64'), Buffer.alloc(1)]).toString('base64');
  Object.assign(held, {document: Buffer.from(source.document, 'hex').toString('base64')}, change?.endsWith('without-cms') ? {} : {cms});
  if (change?.startsWith('expired')) held.now = Date.UTC(2040, 0, 29, 4, 32, 11) / 1000; // one second after notAfter
  return held;
}

export const signerInfoCall = (doc, docs) => (c, ...returned) => checkSignerInfo(heldOf(doc.sources[c.source], c.held, docs), argument(doc.sources[c.source], c.signerInfo), ...returned);

export function replaySignerInfoCases(doc, docs) {
  const ids = new Set(), inputs = new Set(), run = signerInfoCall(doc, docs);
  for (const [name, {set, document, signature}] of Object.entries(doc.sources)) {
    const {publicKey, algo} = certifiedKey(Buffer.from(docs.certKey.certificates['rfc9881-c3-' + set].der, 'base64'));
    assert.equal(verifyPure(parameterSets.get(algo), publicKey, Buffer.from(document, 'hex'), Buffer.from(signature, 'base64')), name !== 'sha384', name);
  }
  for (const c of doc.cases) {
    const {id, rule, expect, ...rest} = c, key = JSON.stringify(rest);
    assert(!ids.has(id) && Object.hasOwn(rules, rule), id);
    ids.add(id);
    assert(!inputs.has(key), id + ' has the input of another case');
    inputs.add(key);
    assert.equal(run(c).result, expect, `${id} (${rule})`);
  }
  for (const [rule, n] of Object.entries(rules)) assert.equal(doc.cases.filter(c => c.rule === rule).length, n, rule);
  for (const result of results) assert(doc.cases.some(c => c.expect === result), result);
  return ids.size;
}
