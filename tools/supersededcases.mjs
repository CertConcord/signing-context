import assert from 'node:assert/strict';
import {replayHostCases} from './hosts.mjs';
import {readSuperseded} from './superseded.mjs';

// An entry of superseded.json for a case with steps, over synthetic files, and changes to it that the index refuses. Each has the message of the check that finds it.
const step = (action, expect, more) => ({action, ...more, expect});
const signed = (exposes, more) => ({...step('sign', 'completed', more), exposes});
const files = {
  'earlier.json': {cases: [{id: 'a', caller: 'one', steps: [step('advance', 'time-advanced', {now: 5}), step('sign', 'spent'), step('status', 'unknown'), step('reset', 'reset')], keyUses: 0}]},
  'present.json': {
    cases: [{id: 'b', steps: [signed('sig'), step('reset', 'elsewhere')]}, {id: 'c', steps: [step('sign', 'spent')]}],
    authenticator: {cases: [{id: 'd', steps: [step('status', 'no-time')]}]},
  },
  'core-only.json': {core: [{id: 'b', steps: [signed('sig'), step('status', 'no-time')]}]},
  'cases-only.json': {cases: [{id: 'b', steps: [signed('sig')]}]},
  'no-steps.json': {cases: [{id: 'e', expect: 'completed'}]},
  'plain.json': {cases: [{id: 'f', expect: 'spent'}, {id: 'g', expect: 'spent', steps: [step('sign', 'spent')]}]},
};
const heading = 'a change', name = 'superseded case a in earlier.json', [{steps, keyUses}] = files['earlier.json'].cases;
// Neither changed step is the last one.
const now = [steps[0], signed('sig'), step('status', 'no-time'), steps[3]];
const read = (steps, more) => readSuperseded({format: 'superseded-index-1', entries: [{file: 'earlier.json', array: '/cases', id: 'a', earlier: {steps: files['earlier.json'].cases[0].steps, keyUses},
  now: {steps, keyUses: 1}, since: heading, heldBy: 'present.json', ...more}]}, f => files[f], `## ${heading}\n`, []);
// The same for a case without steps, whose result is the member expect.
const plain = expect => readSuperseded({format: 'superseded-index-1', entries: [{file: 'plain.json', array: '/cases', id: 'f', earlier: {expect: 'spent'},
  now: {expect}, since: heading, heldBy: 'no-steps.json'}]}, f => files[f], `## ${heading}\n`, []);
const others = name + ' other members of a step', held = i => `${name} step ${i} held by present.json`;
const refused = [
  ['another member of a step', now.with(0, {...now[0], now: 6}), others],
  ['a step less', now.slice(0, 3), others],
  ['a step more', [...now, steps[3]], others],
  ['a present result that no step has', now.with(1, step('sign', 'refused')), held(1)],
  ['a present result that another action has', now.with(2, step('status', 'elsewhere')), held(2)],
  ['a signature that no step exposes', now.with(1, signed('another')), held(1)],
  ['a signature that is left out', now.with(1, step('sign', 'completed')), held(1)],
  ['a second changed step without a match', now.with(2, step('status', 'refused')), held(2)],
  ['a member that earlier does not have', now, name + ' earlier without madeUp', {now: {steps: now, madeUp: 1}}],
  ['another input', now, name + ' replaces caller', {earlier: {steps, caller: 'one'}, now: {steps: now, caller: 'two'}}],
  ['an input that is left out', now, name + ' replaces caller', {earlier: {steps, caller: 'one'}, now: {steps: now}}],
  ['neither steps nor expect', now, name + ' without one of expect and steps', {now: {keyUses: 1}}],
  ['no corpus', now, name + ' held by no corpus', {heldBy: null}],
  ['a corpus without the cases of the authenticator', now, name + ' step 2 held by cases-only.json', {heldBy: 'cases-only.json'}],
  ['a list core for another file', now, name + ' step 1 held by core-only.json', {heldBy: 'core-only.json'}],
  ['a corpus whose cases have no steps', now, name + ' step 1 held by no-steps.json', {heldBy: 'no-steps.json'}],
];

// authenticator: host cases with a first one that has a completed sign step. A host step has no exposes, so an entry cannot claim one for it.
export function checkSupersededSteps(authenticator) {
  assert.equal(read(now).length, 1);
  for (const [what, steps, message, more] of refused) {
    assert.throws(() => read(steps, more), e => e instanceof assert.AssertionError && e.message.split('\n')[0] === message, what);
  }
  assert.equal(plain('completed').length, 1);
  assert.throws(() => plain('refused'), {message: 'superseded case f in plain.json held by no-steps.json'});
  const both = {file: 'plain.json', array: '/cases', id: 'g', earlier: {expect: 'spent', steps: [step('sign', 'spent')]}, now: {expect: 'completed', steps: [signed('sig')]}, since: heading, heldBy: 'present.json'};
  assert.throws(() => readSuperseded({format: 'superseded-index-1', entries: [both]}, f => files[f], `## ${heading}\n`, []), {message: 'superseded case g in plain.json without one of expect and steps'});
  assert.throws(() => readSuperseded({format: 'superseded-index-1', entries: [{...both, now: {expect: 'completed'}, heldBy: null}]}, f => files[f], `## ${heading}\n`, []), {message: 'superseded case g in plain.json drops its steps'});
  const vector = authenticator.cases[0], steps = vector.steps.map(s => s.action === 'sign' ? {...s, exposes: 'sig:key-handle-A:tbs-01'} : s);
  assert.equal(replayHostCases({...authenticator, cases: [vector]}), 1);
  assert.throws(() => replayHostCases({...authenticator, cases: [{...vector, steps}]}), {message: `${vector.id}: the authenticator alone gives a page nothing`});
}
