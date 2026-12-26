import assert from 'node:assert/strict';
import {runActor} from './eku.mjs';
import {edited} from './slhdsachain.mjs';

// serial-name-cases.json: the length of a serial number, the encoding of the serial number in an authorityKeyIdentifier, and the content of
// the names in a subjectAltName. Each case is a list of certificates of earlier corpora or of this one with edits, which have the form that
// slhdsachain.mjs describes. Its list "superseded" names the cases of earlier corpora whose result these rules change; check.mjs gives
// those cases their new result.
const rules = ['serial-number', 'authority-serial-number', 'mail', 'dns', 'uri', 'ip', 'names', 'authority-issuer', 'order', 'actors',
  'chain-serial-number', 'chain-order', 'chain-authority-serial-number'];

// corpora has the certificates of the earlier corpora. No name is in two of them.
export function replaySerialNameCases(doc, corpora, privateKeyDoc) {
  const ids = new Set(), inputs = new Set(), all = [...corpora, doc.certificates], certificates = Object.assign({}, ...all);
  assert.equal(Object.keys(certificates).length, all.reduce((n, c) => n + Object.keys(c).length, 0), 'certificate names');
  for (const c of doc.cases) {
    assert(!ids.has(c.id) && rules.includes(c.rule), c.id);
    ids.add(c.id);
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
  for (const x of Object.keys(doc.certificates)) assert(doc.cases.some(c => c.chain.includes(x)), x + ' is not used');
  // Each rule for the selected certificate has a case that is refused and a control that is not.
  for (const r of ['serial-number', 'authority-serial-number', 'mail', 'dns', 'uri', 'ip', 'names', 'authority-issuer']) {
    for (const expect of ['malformed-der', 'certified']) assert(doc.cases.some(c => c.rule === r && c.actor === 'client' && c.expect === expect), r + expect);
  }
  for (const a of ['credential', 'validity', 'chain', 'chain-array', 'signhash', 'private-key', 'verifier']) {
    for (const x of ['unchanged', 'serial']) assert(ids.has(`${a}-${x}`), `${a}-${x}`);
  }
  return ids.size;
}
