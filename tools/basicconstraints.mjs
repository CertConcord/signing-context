import assert from 'node:assert/strict';
import {runActor} from './eku.mjs';

// basic-constraints-cases.json: the form of a basicConstraints extension of the selected certificate, critical or not, in every check
// that reads the certified key. Its list "superseded" names the cases of earlier corpora whose result the rule changes. Those files
// keep their bytes; superseded.mjs gives their replays the present result.

const rules = ['correct', 'ca', 'path-length', 'form', 'critical', 'other-extension', 'order', 'actors', 'superseded'];

// files has the earlier corpora by file name. A certificate is a variant of this corpus, or one of a named earlier corpus.
export function replayBasicConstraintsCases(doc, files, privateKeyDoc) {
  const ids = new Set(), used = new Set();
  const der = r => {
    if (r.corpus === undefined) used.add(r.variant);
    return (r.corpus === undefined ? doc : files[r.corpus]).certificates[r.variant].der;
  };
  for (const c of doc.cases) {
    assert(!ids.has(c.id) && rules.includes(c.rule), c.id);
    ids.add(c.id);
    assert.equal(runActor(c.actor, c.certificates.map(der), {}, privateKeyDoc, c.id).result, c.expect, c.id);
  }
  for (const r of rules) assert(doc.cases.some(c => c.rule === r), r);
  for (const a of ['credential', 'validity', 'chain', 'chain-array', 'signhash', 'private-key', 'verifier']) {
    assert(ids.has(a + '-empty') && ids.has(a + '-ca-explicit-false'), a);
  }
  // Each superseded case is here too, with the certificate of its corpus and the new result.
  const again = doc.cases.filter(c => c.rule === 'superseded').map(c => [c.certificates[0].corpus, c.certificates[0].variant, c.expect]);
  const listed = doc.superseded.map(s => [s.file, files[s.file].cases.find(c => c.id === s.id).certificates[0].variant, s.expect]);
  assert.deepEqual(again, listed, 'superseded');
  assert.deepEqual([...used].sort(), Object.keys(doc.certificates).sort(), 'every certificate is used');
  return ids.size;
}
