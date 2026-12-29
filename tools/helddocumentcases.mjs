import assert from 'node:assert/strict';
import {checkAttributeList} from './attributelist.mjs';
import {Malformed, certifiedKey} from './certkey.mjs';
import {checkChain} from './chain.mjs';
import {members, tlv} from './der.mjs';
import {parameterSets, verifyPure} from './mu.mjs';
import {checkSignedData} from './signeddata.mjs';
import {checkSignerInfo} from './signerinfo.mjs';
import {listedCertificates} from './signingcert.mjs';
import {checkListedIssuers} from './signingcertchain.mjs';
import {checkSigningTime} from './signingtime.mjs';
import {acceptPoll, acceptResult, acceptSignHash, checkSignRequest} from './signresult.mjs';

// held-document-cases.json: one held state for each check that reads the document. The chain is the one certificate, so the check of the listed issuers takes the state too.
const rules = {accepted: 18, form: 81, before: 19, after: 22, parameters: 1, 'without-cms': 4};
const checks = {
  'attribute-list': x => checkAttributeList(x.held),
  'signing-time': x => checkSigningTime(x.held, {ahead: 0, behind: 0}),
  'signed-data': x => checkSignedData(x.held, x.signedData ?? x.source.signedData),
  'signer-info': x => checkSignerInfo(x.held, x.source.signerInfo),
  'listed-issuers': x => checkListedIssuers(x.held),
  'sign-request': x => checkSignRequest(x.held, x.request),
  result: x => acceptResult(x.held, x.request, {signatures: [x.source.signature]}),
  signhash: x => acceptSignHash(x.held, x.request, {status: 200, body: {signatures: [x.source.signature]}}),
  poll: x => acceptPoll(x.held, x.request, {requestID: x.held.responseID, status: 200, body: {signatures: [x.source.signature]}})
};
const algo = '2.16.840.1.101.3.4.3.17';

function input(doc, der, c) {
  const source = doc.sources[c.source], has = k => Object.hasOwn(c, k), cms = {...source.cms, ...(has('digestAlgorithm') && {digestAlgorithm: c.digestAlgorithm})};
  const held = {request: {certificates: 'chain'}, response: {key: {status: c.keyStatus ?? 'enabled', algo: [algo]}, cert: {certificates: c.repeated ? [der, der] : [der]}},
    now: c.now ?? doc.now, credentialID: 'credential-01', responseID: 'response-01', document: source.document, cms};
  if (has('document')) held.document = c.document?.octets ? Buffer.from(c.document.octets, 'base64') : c.document;
  if (has('without')) delete held[c.without];
  return {source, held, signedData: c.signedData, request: has('request') ? c.request : {credentialID: 'credential-01', operationMode: 'A', signAlgo: algo, hashes: c.hashes ?? source.hashes}};
}

export function replayHeldDocumentCases(doc, certKeyDoc, chainDocs) {
  const ids = new Set(), inputs = new Set(), {der} = certKeyDoc.certificates[doc.certificate], {publicKey} = certifiedKey(Buffer.from(der, 'base64'));
  for (const [name, s] of Object.entries(doc.sources)) assert(verifyPure(parameterSets.get(algo), publicKey, Buffer.from(s.document, 'base64'), Buffer.from(s.signature, 'base64')), name);
  for (const c of doc.cases) {
    const {id, rule, expect, ...rest} = c, key = JSON.stringify(rest);
    assert(!ids.has(id) && !inputs.has(key) && Object.hasOwn(rules, rule), id);
    ids.add(id);
    inputs.add(key);
    assert.equal(checks[c.check](input(doc, der, c)).result, expect, id);
  }
  for (const [rule, n] of Object.entries(rules)) assert.equal(doc.cases.filter(c => c.rule === rule).length, n, rule);
  for (const check of Object.keys(checks)) assert.equal(doc.cases.filter(c => c.check === check && c.rule === 'form').length, 9, check);
  for (const c of doc.cases.filter(c => c.rule === 'parameters')) replayParameters(Buffer.from(c.signedData, 'base64'));
  replayCopies(doc, chainDocs);
  return ids.size;
}

// The second digest algorithm of this SignedData has parameters whose content cannot be read.
function replayParameters(der) {
  const at = (node, ...path) => path.reduce((n, i) => members(der, n)[i], node);
  const digests = at(tlv(der, 0, der.length), 1, 0, 1), parameters = at(digests, 1, 1);
  assert.equal(members(der, digests).length, 2, 'digestAlgorithms');
  assert.throws(() => members(der, parameters), Malformed, 'parameters');
}

// A function that gives an object of its module to the caller gives a copy: what the caller does with it does not change a later call.
function replayCopies(doc, chainDocs) {
  const v2 = Buffer.from(doc.sources.attributes.document, 'base64');
  // The same list as signing-certificate, whose identifier has a hash alone: only the last octets of the type differ.
  const old = Buffer.from(v2.toString('hex').replace('060b2a864886f70d010910022f', '060b2a864886f70d010910020c'), 'hex');
  assert(!old.equals(v2), 'signing-certificate');
  // A signing-certificate-v2 attribute alone, with one identifier by SHAKE128, whose description has options of its own.
  const shake = Buffer.concat([Buffer.from('31463044060b2a864886f70d010910022f31353033303130' + '2f300b060960864801650304020b0420', 'hex'), Buffer.alloc(32)]);
  for (const [document, isV2, first] of [[v2, true, {name: 'sha256', strength: 1}], [old, false, {name: 'sha1'}], [shake, true, {name: 'shake128', strength: 1, options: {outputLength: 32}}]]) {
    const digest = () => listedCertificates(document, isV2)[0].digest, given = digest();
    assert.deepEqual(given, first);
    given.name = 'changed';
    if (given.options) given.options.outputLength = 1;
    assert.deepEqual(digest(), first, first.name);
  }
  const certificates = Object.assign({}, ...chainDocs.map(d => d.certificates));
  const request = {certificates: 'chain'}, response = {key: {status: 'enabled', algo: [algo]}, cert: {certificates: ['ee-by-ca1', 'ca1-by-slh-sha2-128s', 'slh-ca-sha2-128s-by-root', 'root-self-signed'].map(x => certificates[x].der)}}, call = settings => checkChain(request, response, settings).result;
  assert.equal(call(), 'chain-consistent', 'importKey');
  const given = [];
  assert.equal(call({importKey(set) {given.push(set.name); for (const k of Object.keys(set)) set[k] = 0;}}), 'chain-consistent', 'importKey');
  assert(given.length > 0 && given.every(name => name === 'SLH-DSA-SHA2-128s'), 'importKey');
  assert.equal(call(), 'chain-consistent', 'importKey');
}
