import assert from 'node:assert/strict';
import {runActor} from './eku.mjs';
import {edited} from './slhdsachain.mjs';

// extension-value-cases.json: the values of the extensions that the certified key recognizes, critical or not, in every check that reads it,
// and the authorityKeyIdentifier of the last element of a chain. Each case is a list of certificates of earlier corpora with edits, which
// have the form that slhdsachain.mjs describes. Its list "superseded" names the cases of earlier corpora whose result these rules
// change; check.mjs gives those cases their new result.
const rules = ['authority-key-identifier', 'subject-key-identifier', 'subject-alternative-name', 'not-read', 'path-length', 'order', 'actors', 'last-element', 'chain'];

// corpora has the certificates of the earlier corpora. No name is in two of them.
export function replayExtensionValueCases(doc, corpora, privateKeyDoc) {
  const ids = new Set(), inputs = new Set(), used = new Set(), certificates = Object.assign({}, ...corpora);
  assert.equal(Object.keys(certificates).length, corpora.reduce((n, c) => n + Object.keys(c).length, 0), 'certificate names');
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
    for (const x of ['unchanged', 'value', 'length']) assert(ids.has(`${a}-${x}`), `${a}-${x}`);
  }
  assert.equal(used.size, 8, 'every check is used');
  return ids.size;
}
