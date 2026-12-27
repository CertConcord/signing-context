import assert from 'node:assert/strict';
import {certifiedKey} from './certkey.mjs';
import {readChallenge} from './challenge.mjs';
import {runActor} from './eku.mjs';
import {edited} from './slhdsachain.mjs';
import {checkValidity} from './validity.mjs';

// no-revocation-cases.json: certificates with the noRevAvail extension of RFC 9608, in every check that reads the certified key, and as an
// issuer in a chain. Each case is a list of certificates of this file or of an earlier corpus with edits, in the form that slhdsachain.mjs describes.
const rules = {allowed: 19, conflict: 18, value: 11, 'access-information': 26, order: 14, actors: 13, issuer: 9, 'issuer-order': 9};

// corpora has the certificates of the earlier corpora. No name is in two of them.
export function replayNoRevocationCases(doc, corpora, privateKeyDoc) {
  const ids = new Set(), inputs = new Set(), named = new Set(), all = [doc.certificates, ...corpora], certificates = Object.assign({}, ...all);
  assert.equal(Object.keys(certificates).length, all.reduce((n, c) => n + Object.keys(c).length, 0), 'certificate names');
  for (const c of doc.cases) {
    assert(!ids.has(c.id) && Object.hasOwn(rules, c.rule), c.id);
    ids.add(c.id);
    const list = c.chain.map(x => {named.add(x); return Buffer.from(certificates[x].der, 'base64');});
    for (const e of c.edits) {
      const der = edited(list[e.element], e.path, e);
      assert(!der.equals(list[e.element]), c.id + ' has an edit that changes nothing');
      list[e.element] = der;
    }
    const input = [c.actor, ...list.map(x => x.toString('base64'))];
    assert(!inputs.has(input.join()), c.id + ' has the input of another case');
    inputs.add(input.join());
    assert.equal(runActor(c.actor, input.slice(1), {}, privateKeyDoc, c.id).result, c.expect, c.id);
  }
  for (const [rule, n] of Object.entries(rules)) assert.equal(doc.cases.filter(c => c.rule === rule).length, n, rule);
  for (const x of Object.keys(doc.certificates)) assert(named.has(x), x + ' is not used');
  return ids.size;
}

// second-extension-cases.json: two extensions of one kind, with the value of the first or of the second at fault, or of neither.
export function replaySecondExtensionCases(doc, chainDoc) {
  const ids = new Set();
  for (const c of doc.cases) {
    assert(!ids.has(c.id), c.id);
    ids.add(c.id);
    const [name] = c.chain, der = c.edits.reduce((d, e) => edited(d, e.path, e), Buffer.from(chainDoc.certificates[name].der, 'base64'));
    assert.equal(certifiedKey(der).result, c.expect, c.id);
  }
  return ids.size;
}

// refusal-input-cases.json: a refused status with a body that has no challenge, and a certInfo that is not the Boolean true. A case takes the other
// inputs from the case of an earlier corpus that it names in "of".
export function replayRefusalInputCases(doc, challengeDoc, validityDoc, certKeyDoc) {
  const ids = new Set(), of = (d, id) => structuredClone(d.cases.find(c => c.id === id));
  for (const c of doc.cases) {
    assert(!ids.has(c.id), c.id);
    ids.add(c.id);
    if (c.check === 'challenge') {
      const {response, signRequest, challengeRequest} = of(challengeDoc, c.of);
      assert.deepEqual(readChallenge(response, signRequest, challengeRequest, c.reply), c.expect, c.id);
    } else {
      assert.equal(c.check, 'validity', c.id);
      const {request, response, now} = of(validityDoc, c.of), {cert} = response;
      cert.certificates = cert.certificates.map(x => certKeyDoc.certificates[x.certificate].der);
      assert.equal(checkValidity({...request, certInfo: c.certInfo}, response, now).result, c.expect, c.id);
    }
  }
  return ids.size;
}
