import assert from 'node:assert/strict';
import {certifiedKey} from './certkey.mjs';
import {checkListedIssuers, listedIssuerResults} from './signingcertchain.mjs';

// signing-certificate-chain-cases.json: signed attributes that list certificates beside the one of the signer, and the array of the client. chain names
// certificates of earlier corpora, document is the DER of the signed attributes, or the content itself when cms is plain, and change is a fault of the held
// state. The expectation is the whole report.
const rules = {both: 31, covered: 21, earlier: 10, 'issuer-serial': 12, 'none-named': 9, 'not-listed': 14, others: 13, parameters: 6, undetermined: 4, unrestricted: 12};
const changes = {
  'key-disabled': held => {held.response.key.status = 'disabled';},
  'without-cms': held => {delete held.cms;},
  'other-content': held => {held.cms.content = Buffer.concat([Buffer.from(held.cms.content, 'base64'), Buffer.alloc(1)]).toString('base64');}
};

// docs has the corpora with the certificates. No name stands in two of them for different octets.
export function listedIssuerCall(doc, docs) {
  const der = name => {
    const found = new Set(docs.filter(d => Object.hasOwn(d.certificates, name)).map(d => d.certificates[name].der));
    assert.equal(found.size, 1, name);
    return [...found][0];
  };
  return c => {
    const certificates = c.chain.map(der), {algo} = certifiedKey(Buffer.from(certificates[0], 'base64'));
    const cms = {content: doc.content, contentType: '1.2.840.113549.1.7.1', digestAlgorithm: '2.16.840.1.101.3.4.2.3', signedAttributes: c.cms !== 'plain'};
    const held = {request: {certificates: 'chain'}, response: {key: {status: 'enabled', algo: [algo]}, cert: {certificates}}, document: Buffer.from(c.document, 'hex').toString('base64'), cms};
    if (c.change !== undefined) changes[c.change](held);
    return checkListedIssuers(held);
  };
}

export function replayListedIssuerCases(doc, docs) {
  const ids = new Set(), inputs = new Set(), run = listedIssuerCall(doc, docs);
  for (const c of doc.cases) {
    const {id, rule, expect, ...rest} = c, key = JSON.stringify(rest);
    assert(!ids.has(id) && Object.hasOwn(rules, rule), id);
    ids.add(id);
    assert(!inputs.has(key), id + ' has the input of another case');
    inputs.add(key);
    assert.deepEqual(run(c), expect, `${id} (${rule})`);
  }
  for (const [rule, n] of Object.entries(rules)) assert.equal(doc.cases.filter(c => c.rule === rule).length, n, rule);
  for (const result of listedIssuerResults) assert(doc.cases.some(c => c.expect.result === result), result);
  return ids.size;
}
