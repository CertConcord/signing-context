import assert from 'node:assert/strict';
import {isClockAction} from './origin.mjs';
import {Authenticator, Browser, errorAnswer, readAnswer, signatureAnswer} from './twoclocks.mjs';

// two-clock-cases.json and status-time-cases.json: steps of the browser, the authenticator, another client and the RP, each with the state that it gives.
// exposes is the signature that the page gets, and a step without it gives the page none. A clock step names its clock. In a request, checkAnswer and answer
// replace the answer to the check and to the request (null: no answer), requestLost keeps the request from the authenticator, lost loses the response on its
// way to the page, and interrupted stops the browser before it stores that the dispatch mark is gone. beforeCheckAnswer, beforeSign and beforeAnswer are
// steps of a clock or of another client during the call: before the browser has the answer to the check, before the authenticator gets the request, and
// before the browser has the answer to it.
// callerOrigin null is an origin that the browser does not know. reload changes nothing here, because the model keeps every record and both clocks as they
// are.
// The cases of the rule earlier-text have an authenticator that answers op-unknown to the check while it has no time, as an earlier text said.
// lostAnswers: the answer of the authenticator that a case with a lost answer replaces. A lost request would give the same steps.
const corpora = {
  'two-clock-cases.json': {
    rules: {availability: 20, deadline: 29, 'retry-later': 26, answers: 70, 'op-unknown': 12, check: 22, representable: 7, 'two-clocks': 9, release: 24, challenge: 7, reservation: 26},
    lostAnswers: {},
  },
  'status-time-cases.json': {
    rules: {check: 18, status: 4, gap: 7, 'earlier-text': 43},
    lostAnswers: {'earlier-text-reset-then-another-origin-and-the-answer-eleven-is-lost': 11, 'earlier-text-reset-then-another-input-and-the-answer-ten-is-lost': 10,
      'earlier-text-collision-after-a-status-gave-the-result-of-another-input': 10, 'another-client-signs-another-input-and-the-answer-is-lost': 10},
  },
};
const members = ['action', 'alias', 'expect', 'exposes', 'clock', 'now', 'challenge', 'requestChallenge', 'requestPatch', 'callerOrigin', 'checkAnswer', 'answer', 'requestLost',
  'beforeCheckAnswer', 'beforeSign', 'beforeAnswer', 'lost', 'interrupted'];
// The steps during a call: the actions, and the members that each has beside its action.
const callMembers = {advance: ['clock', 'now'], clockRecovered: ['clock', 'now'], clockUnavailable: ['clock'], otherClient: ['requestPatch']};
function checkCallStep({action, ...x}) {
  assert(Object.hasOwn(callMembers, action), `action ${action} during a call`);
  for (const m of Object.keys(x)) assert(callMembers[action].includes(m), `${m} of ${action} during a call`);
  if (action !== 'otherClient') assert(['browser', 'authenticator'].includes(x.clock), `clock ${x.clock} during a call`);
}
const bytes = hex => {
  assert(typeof hex === 'string' && /^(?:[0-9a-f]{2})*$/.test(hex), 'hexadecimal');
  return Buffer.from(hex, 'hex');
};
const key = request => Buffer.from(`sig:${request.keyHandle}:${request.tbs}${Object.hasOwn(request, 'args') ? ':args=' + Buffer.from(request.args).toString('hex') : ''}`);

function run(doc, vector) {
  let step, lostAnswer = null;
  const given = (member, answer) => !Object.hasOwn(step, member) ? answer : step[member] === null ? null : bytes(step[member]);
  const authenticator = new Authenticator(doc.retention, key);
  const otherClient = (op, x) => readAnswer(authenticator.sign(op, {...doc.baseRequest, ...x.requestPatch}), op)?.sig ? 'other-client-signed' : 'other-client-refused';
  const during = (member, op) => {
    for (const x of step[member] ?? []) {
      if (x.action === 'otherClient') assert.equal(otherClient(op, x), 'other-client-signed', vector.id);
      else clocks[x.clock].act(x);
    }
  };
  const call = kind => (op, request) => {
    during('beforeSign', op);
    const raw = step.requestLost ? null : authenticator[kind](op, request), answer = given('answer', raw);
    if (raw && answer === null) lostAnswer = readAnswer(raw, op);
    during('beforeAnswer', op);
    return answer;
  };
  const check = (op, request) => {
    const answer = given('checkAnswer', authenticator.status(op, request));
    during('beforeCheckAnswer', op);
    return answer;
  };
  const browser = new Browser(doc.retention, {check, status: call('status'), sign: call('sign')});
  const clocks = {browser: browser.clock, authenticator: authenticator.clock}, operations = new Map(), rp = new Map(), responses = new Map(), states = [];
  for (step of vector.steps) {
    for (const m of Object.keys(step)) assert(members.includes(m), m);
    // Also those of a call that is not made.
    for (const m of ['beforeCheckAnswer', 'beforeSign', 'beforeAnswer']) (step[m] ?? []).forEach(checkCallStep);
    const {action} = step, alias = step.alias ?? 'one', op = operations.get(alias), origin = Object.hasOwn(step, 'callerOrigin') ? step.callerOrigin : doc.baseOrigin, request = {...doc.baseRequest, ...step.requestPatch};
    let state, page = null;
    if (isClockAction(action)) state = clocks[step.clock].act(step);
    else if (action === 'reserve') {
      operations.set(alias, bytes(step.requestChallenge));
      state = browser.reserve(operations.get(alias), origin, request).state;
    } else if (action === 'reload') state = 'reloaded';
    else if (action === 'reset') {
      browser.records.clear();
      state = 'reset';
    } else if (action === 'otherClient') state = otherClient(op, step);
    else if (action === 'rpIssue') {
      const challenge = bytes(step.challenge);
      rp.set(alias, {op: rp.get(alias)?.op ?? challenge, challenge});
      state = 'rp-issued';
    } else if (action === 'rpClose') {
      rp.get(alias).challenge = null;
      state = 'rp-closed';
    } else if (action === 'rpVerify') {
      const response = responses.get(alias), registered = rp.get(alias);
      state = !response ? 'no-response' : registered.challenge?.equals(response.challenge) && registered.op.equals(response.op) ? 'rp-accepted' : 'rp-rejected';
      if (response) registered.challenge = null;
      responses.delete(alias);
    } else {
      assert(['sign', 'status'].includes(action), action);
      const challenge = Object.hasOwn(step, 'challenge') ? bytes(step.challenge) : op, got = browser.ceremony(action, {op, origin, challenge, request, interrupted: step.interrupted});
      assert.equal(got.state === 'completed', Boolean(got.sig));
      if (got.sig && !step.lost) {
        page = got.sig.toString();
        responses.set(alias, {challenge, op});
      }
      state = got.sig && step.lost ? 'lost' : got.state;
    }
    states.push(page === null ? {expect: state} : {expect: state, exposes: page});
  }
  return {states, keyUses: authenticator.keyUses, lostAnswer};
}

export function replayTwoClockCases(file, doc) {
  const {rules, lostAnswers} = corpora[file], ids = new Set(), inputs = new Set();
  for (const vector of doc.cases) {
    const {id, rule, steps, keyUses} = vector, input = JSON.stringify(steps.map(({expect, exposes, ...x}) => x));
    assert(!ids.has(id) && !inputs.has(input) && Object.hasOwn(rules, rule), id);
    ids.add(id);
    inputs.add(input);
    const {lostAnswer, ...got} = run(doc, vector);
    if (Object.hasOwn(lostAnswers, id)) assert.deepEqual(lostAnswer, {error: lostAnswers[id]}, id);
    assert.deepEqual(got, {states: steps.map(({expect, exposes}) => exposes === undefined ? {expect} : {expect, exposes}), keyUses}, id);
  }
  assert(Object.keys(lostAnswers).every(id => ids.has(id)), 'lost answers');
  for (const [rule, n] of Object.entries(rules)) assert.equal(doc.cases.filter(c => c.rule === rule).length, n, rule);
  // The longest signature that the browser reads, and the next one with a length of four octets and with a length of two that does not hold it.
  const op = Buffer.alloc(16, 1), read = n => readAnswer(signatureAnswer(Buffer.alloc(n, 1), op), op);
  const four = Buffer.concat([Buffer.from([0xa2, 0x06, 0x5a, 0, 1, 0, 0]), Buffer.alloc(0x10000, 1), Buffer.from([0x09, 0x50]), op]);
  assert.equal(read(0xffff).sig.length, 0xffff);
  assert.equal(readAnswer(four, op), null);
  assert.equal(read(0x10000), null);
  assert.equal(readAnswer(Buffer.concat([Buffer.from([0xa2, 0x06, 0x59, 0, 0]), four.subarray(7)]), op), null);
  // The authenticator writes the canonical encoding at this length too, with the octets of the length in their order.
  assert(signatureAnswer(Buffer.alloc(0x10000, 1), op).equals(four));
  assert.deepEqual([...signatureAnswer(Buffer.alloc(0x1020304), op).subarray(2, 7)], [0x5a, 1, 2, 3, 4]);
  // The authenticator looks for a tombstone before it compares the input. The browser treats both answers in the same way, so no case shows it.
  const authenticator = new Authenticator(1, key);
  authenticator.sign(op, doc.baseRequest);
  authenticator.clock.observe(1);
  assert.deepEqual(authenticator.sign(op, {...doc.baseRequest, tbs: 'other'}), errorAnswer(9));
  // The authenticator writes its record before it uses the key, so a call that gives no signature is not repeated.
  let calls = 0;
  const failing = new Authenticator(1, () => {calls++; throw new Error('key');});
  assert.equal(failing.sign(op, doc.baseRequest), null);
  assert.deepEqual(failing.sign(op, doc.baseRequest), errorAnswer(9));
  assert.deepEqual([calls, failing.keyUses], [1, 1]);
  // The signature and the operation ID that are kept are copies.
  const given = Buffer.from('signature'), copying = new Authenticator(100, () => given);
  copying.sign(op, doc.baseRequest);
  given.fill(0);
  assert.equal(readAnswer(copying.status(op, doc.baseRequest), op).sig.toString(), 'signature');
  const browser = new Browser(100, {}), reserved = Buffer.alloc(16, 2);
  browser.reserve(reserved, 'https://rp.example', doc.baseRequest);
  reserved.fill(3);
  assert.equal([...browser.records.values()][0].op[0], 2);
  // A call that takes until the deadline returns no result, and one during which the time is lost gives no answer until the time is back.
  const slow = new Authenticator(1, () => {slow.clock.observe(1); return Buffer.from('late');});
  assert.deepEqual(slow.sign(op, doc.baseRequest), errorAnswer(9));
  assert.deepEqual(slow.status(op, doc.baseRequest), errorAnswer(9));
  const lost = new Authenticator(100, () => {lost.clock.act({action: 'clockUnavailable'}); return Buffer.from('kept');});
  assert.equal(lost.sign(op, doc.baseRequest), null);
  assert.deepEqual(lost.status(op, doc.baseRequest), errorAnswer(11));
  lost.clock.observe(0, true);
  assert.equal(readAnswer(lost.status(op, doc.baseRequest), op).sig.toString(), 'kept');
  // What a key call gives is a signature only as a nonempty Buffer, and the record stands while the call runs.
  for (const made of [Buffer.alloc(0), 'text', new ArrayBuffer(2)]) {
    const other = new Authenticator(1, () => made);
    assert.equal(other.sign(op, doc.baseRequest), null);
    assert.deepEqual(other.sign(op, doc.baseRequest), errorAnswer(9));
    assert.equal(other.keyUses, 1);
  }
  const seen = new Authenticator(1, () => {assert.equal(seen.records.size, 1); return Buffer.from('seen');});
  assert.equal(readAnswer(seen.sign(op, doc.baseRequest), op).sig.toString(), 'seen');
  // The deadline also counts when the time is lost, and the record stays after it.
  const both = new Authenticator(1, () => {both.clock.observe(1); both.clock.act({action: 'clockUnavailable'}); return Buffer.from('gone');});
  assert.deepEqual(both.sign(op, doc.baseRequest), errorAnswer(9));
  assert.deepEqual(both.sign(op, doc.baseRequest), errorAnswer(9));
  assert.equal(both.keyUses, 1);
  // A deadline that is reached when the call returns counts before what the call gave.
  for (const give of [() => {throw new Error('key');}, () => Buffer.alloc(0), () => 'text']) {
    const late = new Authenticator(1, () => {late.clock.observe(1); return give();});
    assert.deepEqual(late.sign(op, doc.baseRequest), errorAnswer(9));
  }
  // What the first dispatch and a retry give the authenticator are copies.
  const sent = [], mark = id => {sent.push(id); id.fill(3); return null;}, answers = [errorAnswer(9)];
  const twice = new Browser(100, {check: () => answers[0], sign: (id, r) => {r.tbs = 'changed'; return mark(id);}, status: (id, r) => {r.keyHandle = 'changed'; return mark(id);}});
  twice.reserve(Buffer.alloc(16, 2), 'https://rp.example', doc.baseRequest);
  for (const challenge of [Buffer.alloc(16, 2), Buffer.alloc(16, 4)]) twice.ceremony('sign', {op: Buffer.alloc(16, 2), origin: 'https://rp.example', challenge, request: doc.baseRequest});
  const [kept] = [...twice.records.values()];
  assert.deepEqual([sent.length, kept.op[0], kept.request.tbs, kept.request.keyHandle], [2, 2, doc.baseRequest.tbs, doc.baseRequest.keyHandle]);
  // The authenticator gets copies of a reservation.
  const spoil = id => {id.fill(3); return null;};
  const asking = new Browser(100, {check: (id, r) => {spoil(id); r.tbs = 'changed'; return errorAnswer(9);}, sign: spoil, status: spoil});
  asking.reserve(Buffer.alloc(16, 2), 'https://rp.example', doc.baseRequest);
  asking.ceremony('sign', {op: Buffer.alloc(16, 2), origin: 'https://rp.example', challenge: Buffer.alloc(16, 2), request: doc.baseRequest});
  const [held] = [...asking.records.values()];
  assert.deepEqual([held.op[0], held.request.tbs], [2, doc.baseRequest.tbs]);
  // Steps during a call that are refused, in a sign request without a reservation, which makes no call.
  const wrong = {'action typo during a call': {action: 'typo', clock: 'browser'}, 'requestPatch of advance during a call': {action: 'advance', clock: 'browser', now: 1, requestPatch: {}},
    'now of otherClient during a call': {action: 'otherClient', now: 1}, 'clock undefined during a call': {action: 'clockUnavailable'}, 'clock other during a call': {action: 'clockUnavailable', clock: 'other'}};
  const request = {action: 'reserve', requestChallenge: '01', expect: 'invalid-reservation'};
  for (const m of ['beforeCheckAnswer', 'beforeSign', 'beforeAnswer']) for (const [message, x] of Object.entries(wrong))
    assert.throws(() => run(doc, {id: m, steps: [request, {action: 'sign', [m]: [x]}]}), {message});
  assert.deepEqual(run(doc, {id: 'no call', steps: [request, {action: 'sign'}]}).states.at(-1), {expect: 'unknown-binding'});
  return ids.size;
}
