import assert from 'node:assert/strict';
import {runActor} from './eku.mjs';
import {edited} from './slhdsachain.mjs';

// certificate-fields-cases.json: the two signature algorithm fields, the issuer and the subject of the selected certificate, in every check
// that reads the certified key; the names of the issuers in a chain, and the signature algorithm fields of the last one. Each case is a list of certificates of earlier corpora with
// edits, which have the form that slhdsachain.mjs describes. Its list "superseded" names the cases of earlier corpora whose result
// these rules change; check.mjs gives those cases their new result.
const rules = ['fields', 'parameters', 'not-allowed', 'issuer', 'subject', 'order', 'actors', 'chain', 'last-element'];

export function replayCertificateFieldsCases(doc, certKeyDoc, chainCertificates, privateKeyDoc) {
  const ids = new Set(), inputs = new Set(), used = new Set();
  const certificates = {...certKeyDoc.certificates, ...chainCertificates};
  for (const c of doc.cases) {
    assert(!ids.has(c.id) && rules.includes(c.rule), c.id);
    ids.add(c.id);
    used.add(c.actor);
    const list = c.chain.map(x => Buffer.from(certificates[x].der, 'base64'));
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
  for (const r of rules) assert(doc.cases.some(c => c.rule === r), r);
  for (const a of ['credential', 'validity', 'chain', 'chain-array', 'signhash', 'private-key', 'verifier']) {
    for (const x of ['unchanged', 'algorithm', 'hash', 'name']) assert(ids.has(`${a}-${x}`), `${a}-${x}`);
  }
  assert.equal(used.size, 8, 'every check is used');
  return ids.size;
}
