import assert from 'node:assert/strict';
import {certifiedKey} from './certkey.mjs';
import {checkCmsInput, signedAttributes} from './cms.mjs';
import {parameterSets, verifyPure} from './mu.mjs';
import {signerInfoCall} from './signerinfocases.mjs';
import {signingCertificateCalls} from './signingcertcases.mjs';

// content-attribute-cases.json. A content is a list of parts, octets in hexadecimal and numbers of zero octets. docs has certKey, signerInfo, result, the corpora that
// signingCertificateCalls takes, and signingCertificate and algorithmProtection as they were merged.
export function replayContentAttributeCases(doc, docs) {
  const octets = parts => Buffer.concat(parts.map(x => typeof x === 'number' ? Buffer.alloc(x) : Buffer.from(x, 'hex')));
  const keyOf = set => certifiedKey(Buffer.from(docs.certKey.certificates['rfc9881-c3-' + set].der, 'base64'));
  const ids = new Set(), inputs = new Set(), content = id => octets(doc.cases.find(c => c.id === id).content);
  for (const c of doc.cases) {
    const {id, expect, ...input} = c, key = JSON.stringify(input);
    assert(!ids.has(id) && !inputs.has(key), id);
    ids.add(id);
    inputs.add(key);
    const bytes = octets(c.content), document = c.document === undefined ? bytes : Buffer.from(c.document, 'hex');
    const cms = {content: bytes.toString('base64'), contentType: c.contentType, digestAlgorithm: c.digestAlgorithm, signedAttributes: c.signedAttributes};
    assert.equal(checkCmsInput(document, cms, keyOf(c.set).algo).result, expect, id);
  }
  // The strict reader of the signed attributes does not know these two contents.
  for (const id of ['attributes-of-more-than-65535-octets', 'value-with-a-bad-length-in-an-ordered-set']) assert.equal(signedAttributes(content(id)), null, id);
  assert(content('attributes-of-more-than-65535-octets').length > 0x10000);
  // A real signature over signed attributes: it verifies over them as a content, and in a SignerInfo that has them.
  // The signature of the source sha384 is not one over its document.
  const signed = Object.entries(docs.signerInfo.sources).filter(([name, x]) => x.cms.signedAttributes && name !== 'sha384').map(([, x]) => x);
  assert(signed.length > 0);
  for (const source of signed) {
    const bytes = Buffer.from(source.document, 'hex'), {publicKey, algo} = keyOf(source.set);
    assert.equal(verifyPure(parameterSets.get(algo), publicKey, bytes, Buffer.from(source.signature, 'base64')), true, source.set);
    const cms = {content: bytes.toString('base64'), contentType: '1.2.840.113549.1.7.1', digestAlgorithm: '2.16.840.1.101.3.4.2.3', signedAttributes: false};
    assert.equal(checkCmsInput(bytes, cms, algo).result, 'cms-content-signed-attributes', source.set);
  }
  const found = docs.signerInfo.cases.filter(c => c.expect === 'signer-info-consistent' && docs.signerInfo.sources[c.source].cms.signedAttributes);
  assert(found.length > 0);
  for (const c of found) assert.equal(signerInfoCall(docs.signerInfo, docs)(c).result, c.expect, c.id);
  // The merged cases whose content has the form of signed attributes keep their earlier result with a content of another form. The replays of the
  // attribute list and of the signing-time do the same for theirs.
  const text = Buffer.from('A content that is text.'), plain = c => ({...c, document: text.toString('hex'), cms: {...c.cms, content: text.toString('base64')}});
  const taken = (from, id) => from.cases.find(c => c.id === id);
  for (const from of [docs.signingCertificate, docs.algorithmProtection]) {
    const c = taken(from, 'plain');
    assert.equal(signingCertificateCalls(from, docs)[c.call]({...c, document: text.toString('hex')}).result, c.expect.result, c.call);
  }
  return ids.size;
}
