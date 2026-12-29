import assert from 'node:assert/strict';
import {replayHostCases} from './hosts.mjs';
import {replayOriginCases} from './origin.mjs';
import {replayRemoteCases} from './remote.mjs';
import {replayCases} from './replay.mjs';

const models = {core: replayCases, hosts: replayHostCases, origin: replayOriginCases, remote: replayRemoteCases};
// One text for one input: the members are in the order of their names.
const sorted = (key, value) => value && typeof value === 'object' && !Array.isArray(value) ? Object.fromEntries(Object.entries(value).sort(([a], [b]) => a < b ? -1 : 1)) : value;
const text = ({id, ...input}) => JSON.stringify(input, sorted);
const memberNames = cases => new Set(cases.flatMap(c => [...Object.keys(c), ...(c.steps ?? []).flatMap(s => Object.keys(s).map(k => `steps.${k}`))]));

// Replays a corpus whose lists are vectors of the models above: input-condition-cases.json, approval-grant-cases.json renewal-and-form-cases.json and model-point-cases.json. sizes has the lists of the corpus and
// their lengths, bases the corpus whose base values each model takes, and others has, for a model, vectors of further corpora. The checks are against mistakes:
// an id that is not new, a member whose name no vector of the base corpus has, an empty patch, a vector without steps, and the text of an input that is already
// there. They do not find two texts that give the same input, such as a patch with a base value or a member that this kind of vector does not use.
export function replayModelLists(doc, sizes, bases, others = {}) {
  const names = Object.keys(sizes);
  assert.deepEqual(Object.keys(doc).sort(), ['description', 'note', ...names].sort());
  const earlier = new Set([...Object.values(bases).flatMap(base => base.cases), ...Object.values(others).flat()].map(c => c.id)), ids = names.flatMap(name => doc[name].map(c => c.id));
  assert(new Set(ids).size === ids.length && !ids.some(id => earlier.has(id)), 'the id of another vector');
  let count = 0;
  for (const name of names) {
    const {cases} = bases[name], known = memberNames(cases), inputs = new Set([...cases, ...(others[name] ?? [])].map(text));
    assert.equal(new Set(cases.map(text)).size, cases.length, `${name}: an input twice in the base corpus`);
    for (const c of doc[name]) {
      assert(typeof c.id === 'string' && c.id.length > 0, `${name}: a vector without an id`);
      const single = name === 'hosts' && ['claim', 'outcome'].includes(c.kind);
      assert(single ? !Object.hasOwn(c, 'steps') : c.steps.length > 0, `${c.id}: ${single ? 'steps' : 'no steps'}`);
      assert(c.kind !== 'claim' || Object.hasOwn(bases.hosts.hosts, c.host), `${c.id}: unknown host`);
      for (const member of memberNames([c])) assert(known.has(member), `${c.id}: ${member}`);
      for (const [k, v] of [c, ...(c.steps ?? [])].flatMap(Object.entries)) assert(!k.endsWith('Patch') || typeof v === 'object' && Object.keys(v).length > 0, `${c.id}: empty ${k}`);
      assert(!inputs.has(text(c)), `${c.id}: the input of another vector`);
      inputs.add(text(c));
    }
    assert.equal(models[name]({...bases[name], cases: doc[name]}), sizes[name], name);
    count += sizes[name];
  }
  return count;
}
