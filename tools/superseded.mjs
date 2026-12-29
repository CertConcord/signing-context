import assert from 'node:assert/strict';
import {isDeepStrictEqual} from 'node:util';

// superseded.json: every case of an earlier corpus whose expectation a later change replaced. Those files keep their bytes, so their replays take the
// present expectation from here. earlier and now are members of the case: earlier as the file states them, now as they are at present. A member of
// earlier that now leaves out has no expectation any more, and now has no other members than earlier. It has either expect or steps. For a case with
// steps, both hold all of them, and the steps differ only in expect and exposes. since is a heading of CHANGES.md, and heldBy a corpus with a case that
// has the present result.
// The members of a case that state a result. An entry replaces no other one, so a case keeps its input.
const resultMembers = ['expect', 'steps', 'selected', 'valid', 'keyUses'];
const members = ['file', 'array', 'id', 'earlier', 'now', 'since', 'heldBy'];
const has = Object.hasOwn, isObject = x => x !== null && typeof x === 'object' && !Array.isArray(x);
// A result is written alone or as the member result of an object.
const result = expect => isObject(expect) ? expect.result : expect;
const given = ({expect, exposes, ...step}) => step, outcome = ({expect, exposes}) => ({expect, exposes});

// The array at a JSON Pointer (RFC 6901).
function arrayAt(doc, pointer) {
  assert(pointer.startsWith('/'), pointer);
  const at = pointer.slice(1).split('/').map(x => x.replace(/~1/g, '/').replace(/~0/g, '~')).reduce((x, k) => isObject(x) && has(x, k) ? x[k] : undefined, doc);
  assert(Array.isArray(at), 'no array at ' + pointer);
  return at;
}

function caseOf(doc, {array, id}, name) {
  const found = arrayAt(doc, array).filter(c => c.id === id);
  assert.equal(found.length, 1, name + ' in its array');
  return found[0];
}

function before(a, b) {
  const k = ['file', 'array', 'id'].find(k => a[k] !== b[k]);
  return k !== undefined && a[k] < b[k];
}

// For each step that changes, the corpus of heldBy has one with the same action and the present outcome, in its cases, in its list core or in the cases of its authenticator.
function checkSteps(e, held, name) {
  assert.deepEqual(e.now.steps.map(given), e.earlier.steps.map(given), name + ' other members of a step');
  // The list core holds vectors of the model of cases.json, so only an entry of that file takes a result from it.
  const present = [...held.cases ?? [], ...e.file === 'cases.json' ? held.core ?? [] : [], ...held.authenticator?.cases ?? []].flatMap(c => c.steps ?? []);
  e.now.steps.forEach((step, i) => {
    if (isDeepStrictEqual(outcome(step), outcome(e.earlier.steps[i]))) return;
    assert(present.some(x => x.action === step.action && isDeepStrictEqual(outcome(x), outcome(step))), `${name} step ${i} held by ${e.heldBy}`);
  });
}

// The entries, after every comparison with the files that they name. read gives a JSON file of the root, and lists are the corpora that hold a list
// "superseded" of their own, which stays as it was merged and has to agree with the entries.
export function readSuperseded(index, read, changes, lists) {
  assert.deepEqual(Object.keys(index), ['format', 'entries']);
  assert.equal(index.format, 'superseded-index-1');
  const headings = changes.split('\n').filter(l => l.startsWith('## '));
  index.entries.forEach((e, i) => {
    const name = `superseded case ${e.id} in ${e.file}`;
    assert.deepEqual(Object.keys(e), members, name);
    assert(i === 0 || before(index.entries[i - 1], e), name + ' order');
    const c = caseOf(read(e.file), e, name);
    assert(isObject(e.earlier) && isObject(e.now) && Object.keys(e.now).length > 0, name + ' members');
    for (const [k, v] of Object.entries(e.earlier)) {
      assert(resultMembers.includes(k), `${name} replaces ${k}`);
      assert.deepEqual(c[k], v, `${name} earlier ${k}`);
      if (has(e.now, k)) assert.notDeepEqual(e.now[k], v, `${name} ${k} did not change`);
    }
    for (const k of Object.keys(e.now)) assert(has(e.earlier, k), `${name} earlier without ${k}`);
    assert(has(e.now, 'expect') !== has(e.now, 'steps'), name + ' without one of expect and steps');
    assert(!has(e.earlier, 'steps') || has(e.now, 'steps'), name + ' drops its steps');
    assert.equal(headings.filter(h => h === '## ' + e.since).length, 1, `${name} heading`);
    if (has(e.now, 'steps')) {
      assert(e.heldBy !== null, name + ' held by no corpus');
      checkSteps(e, read(e.heldBy), name);
    } else if (e.heldBy !== null) assert(read(e.heldBy).cases.some(x => result(x.expect) === result(e.now.expect)), `${name} held by ${e.heldBy}`);
  });
  for (const s of lists.flatMap(d => d.superseded)) {
    const name = `listed case ${s.id} in ${s.file}`, doc = read(s.file);
    // A case of the list "through" of credential-list-cases.json has no expectation of its own. It takes the one of the case that it names.
    const through = doc.through?.find(c => c.id === s.id);
    const key = through ? {file: `credential-${through.members ? 'authorization' : 'info'}-cases.json`, id: through.of} : s;
    const e = index.entries.find(x => x.file === key.file && x.id === key.id);
    assert(e, name + ' has no entry');
    assert.deepEqual([e.earlier.expect, e.now.expect], [s.earlier, s.expect], name);
  }
  return index.entries;
}

// A corpus with the present expectations in place of the earlier ones.
export function withSuperseded(file, doc, entries) {
  const next = structuredClone(doc);
  for (const e of entries.filter(x => x.file === file)) {
    const c = caseOf(next, e, `superseded case ${e.id} in ${file}`);
    for (const k of Object.keys(e.earlier)) delete c[k];
    Object.assign(c, structuredClone(e.now));
  }
  return next;
}
