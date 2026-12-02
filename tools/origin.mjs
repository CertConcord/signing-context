import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';

const validBytes = bytes => Array.isArray(bytes) && bytes.length > 0 &&
  bytes.every(byte => Number.isInteger(byte) && byte >= 0 && byte <= 255);

function sameInput(bound, request) {
  if (bound.rpId !== request.rpId || bound.credentialId !== request.credentialId ||
      bound.keyHandle !== request.keyHandle || bound.tbs !== request.tbs ||
      Object.hasOwn(bound, 'args') !== Object.hasOwn(request, 'args')) return false;
  return !Object.hasOwn(bound, 'args') ||
    (validBytes(request.args) && Buffer.from(bound.args).equals(Buffer.from(request.args)));
}

// One trusted browser client. The alias is a fixture handle, not a caller-chosen operation ID.
// Production ID generation needs a CSPRNG and durable storage before authenticator dispatch.
export function replayOriginCases(corpus) {
  assert.equal(corpus.format, 'synthetic-same-client-origin-v1');
  assert.equal(new Set(corpus.cases.map(x => x.id)).size, corpus.cases.length);
  for (const vector of corpus.cases) {
    const aliases = new Map();
    const browserRecords = new Map();
    const authenticatorRecords = new Map();
    let invocations = 0;
    for (const step of vector.steps) {
      const op = aliases.get(step.alias);
      const request = {...structuredClone(corpus.baseRequest),
        ...structuredClone(step.requestPatch ?? {})};
      const callerOrigin = step.callerOrigin ?? corpus.baseOrigin;
      let state;
      let page = null;
      if (step.action === 'reserve') {
        if (aliases.has(step.alias) || Object.hasOwn(step, 'pageOperationId') ||
            typeof callerOrigin !== 'string' || callerOrigin.length === 0 ||
            (Object.hasOwn(request, 'args') && !validBytes(request.args))) {
          state = 'invalid-reservation';
        } else {
          // The browser alone mints the ID. The RP uses it as the first ceremony challenge.
          const minted = randomBytes(16).toString('hex');
          aliases.set(step.alias, minted);
          browserRecords.set(minted, {...request, origin: callerOrigin, phase: 'reserved'});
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
            if (step.challengeKind === 'fresh') state = 'challenge-mismatch';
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
            if (bound.phase === 'reserved') state = 'unknown';
            else if (!held || held.phase === 'unresolved') state = 'unresolved';
            else if (held.phase === 'spent') state = step.action === 'sign' ? 'spent' : 'unknown';
            else if (step.lost === true) state = 'lost';
            else {
              bound.phase = 'completed';
              state = 'completed';
              // Both the signed authenticator extension and client extension result are withheld
              // until the same trusted-origin and durable-record check has passed.
              page = {authenticatorDataSig: held.sig, clientExtensionSignature: held.sig};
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
