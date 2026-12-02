import assert from 'node:assert/strict';

const validChallenge = value => typeof value === 'string' &&
  /^(?:[0-9a-f]{2}){16,64}$/.test(value);

const validBytes = bytes => Array.isArray(bytes) && bytes.length > 0 &&
  bytes.every(byte => Number.isInteger(byte) && byte >= 0 && byte <= 255);

function sameInput(bound, request) {
  if (bound.rpId !== request.rpId || bound.credentialId !== request.credentialId ||
      bound.keyHandle !== request.keyHandle || bound.tbs !== request.tbs ||
      Object.hasOwn(bound, 'args') !== Object.hasOwn(request, 'args')) return false;
  return !Object.hasOwn(bound, 'args') ||
    (validBytes(request.args) && Buffer.from(bound.args).equals(Buffer.from(request.args)));
}

// One trusted browser client. The alias is a fixture handle for an RP-issued challenge.
// The RP keeps its expected challenge separately and verifies the returned client data.
export function replayOriginCases(corpus) {
  assert.equal(corpus.format, 'synthetic-same-client-origin-v1');
  assert.equal(new Set(corpus.cases.map(x => x.id)).size, corpus.cases.length);
  for (const vector of corpus.cases) {
    const aliases = new Map();
    const rpRecords = new Map();
    const rpIssued = new Set();
    const pageResponses = new Map();
    const browserRecords = new Map();
    const authenticatorRecords = new Map();
    let invocations = 0;
    for (const step of vector.steps) {
      const op = aliases.get(step.alias);
      const request = {...structuredClone(corpus.baseRequest),
        ...structuredClone(step.requestPatch ?? {})};
      const callerOrigin = Object.hasOwn(step, 'callerOrigin') ?
        step.callerOrigin : corpus.baseOrigin;
      let state;
      let page = null;
      if (step.action === 'rpIssue') {
        if (!validChallenge(step.challenge) || rpIssued.has(step.challenge))
          state = 'invalid-rp-challenge';
        else {
          rpIssued.add(step.challenge);
          const prior = rpRecords.get(step.alias);
          rpRecords.set(step.alias, {op: prior?.op ?? step.challenge,
            challenge: step.challenge});
          state = 'rp-issued';
        }
      } else if (step.action === 'rpVerify') {
        const response = pageResponses.get(step.alias);
        const registered = rpRecords.get(step.alias);
        state = response && step.assertionVerified === true &&
          response.challenge === registered?.challenge &&
          response.op === registered.op ? 'rp-accepted' : 'rp-rejected';
        if (registered) registered.challenge = null;
      } else if (step.action === 'reserve') {
        // The browser sees the WebAuthn request; only the RP knows its issued challenge.
        const requestedChallenge = step.requestChallenge;
        if (aliases.has(step.alias) || !validChallenge(requestedChallenge) ||
            (Object.hasOwn(step, 'pageOperationId') &&
              step.pageOperationId !== requestedChallenge) ||
            browserRecords.has(requestedChallenge) ||
            typeof callerOrigin !== 'string' || callerOrigin.length === 0 ||
            (Object.hasOwn(request, 'args') && !validBytes(request.args))) {
          state = 'invalid-reservation';
        } else {
          aliases.set(step.alias, requestedChallenge);
          browserRecords.set(requestedChallenge, {...request, origin: callerOrigin,
            firstChallenge: requestedChallenge, phase: 'reserved'});
          state = 'reserved';
        }
      } else if (step.action === 'reload') {
        // Durable browser and authenticator records survive a browser process restart.
        state = 'reloaded';
      } else if (step.action === 'reset') {
        browserRecords.clear();
        state = 'reset';
      } else if (step.action === 'foreign-result') {
        assert(op, `${vector.id}: foreign result needs a reserved ID`);
        authenticatorRecords.set(op, {phase: 'completed', sig: 'foreign-signature'});
        state = 'foreign-result-injected';
      } else if (step.action === 'lose-authenticator-result') {
        assert(op, `${vector.id}: lost result needs an ID`);
        authenticatorRecords.set(op, {phase: 'unresolved'});
        state = 'result-unresolved';
      } else if (step.action === 'expire') {
        assert(op, `${vector.id}: expiry needs an ID`);
        authenticatorRecords.set(op, {phase: 'spent'});
        state = 'expired';
      } else if (step.action === 'sign' || step.action === 'status') {
        const challenge = step.challengeAlias ? aliases.get(step.challengeAlias) :
          (step.challenge ?? op);
        const bound = op && browserRecords.get(op);
        if (!bound) state = 'unknown-binding';
        else if (bound.origin !== callerOrigin) state = 'origin-denied';
        else if (bound.rpId !== request.rpId ||
                 bound.credentialId !== request.credentialId ||
                 bound.keyHandle !== request.keyHandle) state = 'scope-mismatch';
        else if (step.action === 'sign' && !sameInput(bound, request))
          state = 'input-mismatch';
        else {
          let held = authenticatorRecords.get(op);
          if (step.action === 'sign' && bound.phase === 'reserved') {
            if (!validChallenge(challenge) || challenge !== bound.firstChallenge)
              state = 'challenge-mismatch';
            else if (held) state = 'foreign-result';
            else {
              // The durable dispatch marker precedes the only signing invocation.
              bound.phase = 'dispatched';
              invocations++;
              held = {phase: 'completed',
                sig: `sig:${bound.keyHandle}:${bound.tbs}${Object.hasOwn(bound, 'args')
                  ? `:args=${Buffer.from(bound.args).toString('hex')}` : ''}`};
              authenticatorRecords.set(op, held);
            }
          }
          if (!state) {
            if (!validChallenge(challenge) ||
                (step.action === 'status' && challenge === bound.firstChallenge))
              state = 'challenge-mismatch';
            else if (bound.phase === 'reserved') state = 'unknown';
            else if (!held || held.phase === 'unresolved') state = 'unresolved';
            else if (held.phase === 'spent') state = step.action === 'sign' ? 'spent' : 'unknown';
            else if (step.lost === true) state = 'lost';
            else {
              bound.phase = 'completed';
              state = 'completed';
              // Both the signed authenticator extension and client extension result are withheld
              // until the same trusted-origin and durable-record check has passed.
              page = {authenticatorDataSig: held.sig, clientExtensionSignature: held.sig,
                challenge, op};
              pageResponses.set(step.alias, page);
            }
          }
        }
      } else throw new Error(`Unknown origin action ${step.action}`);
      assert.equal(state, step.expect, `${vector.id}: ${step.action}`);
      if (step.exposes === true) {
        assert(page, `${vector.id}: missing page result`);
        assert.equal(page.authenticatorDataSig, step.signature ??
          `sig:${request.keyHandle}:${request.tbs}${Object.hasOwn(request, 'args')
            ? `:args=${Buffer.from(request.args).toString('hex')}` : ''}`, vector.id);
        assert.equal(page.clientExtensionSignature, page.authenticatorDataSig, vector.id);
      } else assert.equal(page, null, `${vector.id}: page-visible signature`);
    }
    assert.equal(invocations, vector.invocations, `${vector.id}: signing invocations`);
  }
  return corpus.cases.length;
}
