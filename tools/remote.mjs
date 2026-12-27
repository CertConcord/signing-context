import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {isDeepStrictEqual} from 'node:util';

const validOperationId = value => typeof value === 'string' &&
  /^(?:[0-9a-f]{2}){16,64}$/.test(value);
const validBytes = value => Array.isArray(value) &&
  value.every(byte => Number.isInteger(byte) && byte >= 0 && byte <= 255);
const validAlgorithm = value => value && typeof value === 'object' &&
  typeof value.name === 'string' && value.name.length > 0;
const validResolvedKey = value =>
  typeof value.provider === 'string' && value.provider.length > 0 &&
  typeof value.keyIdentity === 'string' && value.keyIdentity.length > 0;
const validRetention = value => Number.isInteger(value) &&
  value >= 1 && value <= 0xffffffff;

// A reading of a trusted clock is a safe integer of 0 or more. Any other value is no time and is not rounded.
export const validTime = value => Number.isSafeInteger(value) && value >= 0;

function sameKey(selection, record) {
  return selection.provider === record.provider &&
    selection.keyIdentity === record.keyIdentity;
}

function sameSignRequest(request, record) {
  return request.keyId === record.keyId && validBytes(request.data) &&
    Buffer.from(request.data).equals(Buffer.from(record.data)) &&
    isDeepStrictEqual(request.algorithm, record.algorithm);
}

function matchesOutcome(evidence, record, origin, operationId) {
  return evidence.signatureVerified === true &&
    evidence.origin === origin && evidence.operationId === operationId &&
    evidence.keyId === record.keyId && evidence.provider === record.provider &&
    evidence.keyIdentity === record.keyIdentity &&
    isDeepStrictEqual(evidence.algorithm, record.algorithm) &&
    validBytes(evidence.data) &&
    Buffer.from(evidence.data).equals(Buffer.from(record.data)) &&
    typeof evidence.signature === 'string' && /^[0-9a-f]{64}$/.test(evidence.signature);
}

function syntheticSignature(record) {
  return createHash('sha256').update(JSON.stringify([
    record.provider, record.keyIdentity, record.algorithm,
    Buffer.from(record.data).toString('hex')
  ])).digest('hex');
}

// A proposed platform boundary, with authenticated browser origin and resolved provider/key
// supplied independently of the caller's request. It is not a WebKit implementation.
export function replayRemoteCases(corpus) {
  assert.equal(corpus.format, 'synthetic-remote-key-boundary-v1');
  assert(validRetention(corpus.operationRetention));
  assert.equal(new Set(corpus.cases.map(x => x.id)).size, corpus.cases.length);
  for (const vector of corpus.cases) {
    // A case override represents the returned handle's retention value.
    const retention = Object.hasOwn(vector, 'operationRetention') ?
      vector.operationRetention : corpus.operationRetention;
    const records = new Map();
    let selection = structuredClone(corpus.baseSelection);
    // The latest reading that the platform has observed, in any state of the clock. It is durable, like the operation records.
    let latest = null;
    let clockAvailable = false;
    let invocations = 0;
    function expireCompleted() {
      for (const entry of records.values()) {
        if (entry.phase === 'completed' && latest >= entry.resultDeadline) {
          entry.phase = 'spent';
          entry.signature = null;
          entry.completedAt = null;
          entry.resultDeadline = null;
        }
      }
    }
    // Takes one reading and says whether the clock is trusted with it. A reading that is no time, or is earlier than the latest one, makes the
    // clock unavailable. A later reading counts in any state of the clock and erases each result whose deadline it has reached, because no
    // recovery is accepted before that reading. Only a recovery makes an unavailable clock available again.
    function observe(reading, recovery = false) {
      if (!validTime(reading) || latest !== null && reading < latest) {
        clockAvailable = false;
        return false;
      }
      latest = reading;
      expireCompleted();
      if (recovery) clockAvailable = true;
      return clockAvailable;
    }
    // The start time is a reading too. When it is no time, there is no latest reading and any time can recover the clock.
    observe(Object.hasOwn(vector, 'startsAt') ? vector.startsAt : 0, true);
    function outcomeEvidence(step, entry, origin, operationId) {
      return {
        authenticated: true, signatureVerified: true,
        origin, operationId, keyId: entry.keyId,
        provider: entry.provider, keyIdentity: entry.keyIdentity,
        algorithm: structuredClone(entry.algorithm), data: [...entry.data],
        signature: syntheticSignature(entry),
        ...structuredClone(step.outcomeEvidencePatch ?? {})
      };
    }
    for (const step of vector.steps) {
      const origin = Object.hasOwn(step, 'browserOrigin') ?
        step.browserOrigin : corpus.baseOrigin;
      const request = {...structuredClone(corpus.baseRequest),
        ...structuredClone(step.requestPatch ?? {})};
      const recordKey = JSON.stringify([origin, request.operationId]);
      const record = records.get(recordKey);
      let state;
      let pageSignature = null;
      if (Object.hasOwn(step, 'clockNow'))
        observe(step.clockNow);
      if (step.action === 'changeSelection') {
        selection = {...selection, ...structuredClone(step.selectionPatch)};
        state = 'selection-changed';
      } else if (step.action === 'restart') {
        // The operation records and consumed dispatch markers are durable platform state.
        for (const entry of records.values())
          if (entry.phase === 'reserved') entry.phase = 'spent';
        state = 'restarted';
      } else if (step.action === 'advance') {
        state = observe(step.now) ? 'time-advanced' : 'clock-unavailable';
      } else if (step.action === 'clockUnavailable') {
        clockAvailable = false;
        state = 'clock-unavailable';
      } else if (step.action === 'clockRecovered') {
        state = observe(step.now, true) ? 'clock-recovered' : 'clock-unavailable';
      } else if (step.action === 'inspectPhase') {
        state = record?.phase ?? 'absent';
      } else if (step.action === 'inspectResult') {
        state = record ? `${record.phase}:${record.signature === null ? 'erased' : 'retained'}` : 'absent';
      } else if (step.action === 'deliverOutcome') {
        // A provider may redeliver the authenticated completion after its first delivery.
        // It cannot replace stored bytes, renew the deadline or revive a spent tombstone.
        if (!clockAvailable) state = 'clock-unavailable';
        else if (!record) state = 'unknown';
        else if (record.phase === 'spent') state = 'op-spent';
        else if (record.phase !== 'completed') state = 'unresolved';
        else {
          const evidence = outcomeEvidence(step, record, origin, request.operationId);
          if (evidence.authenticated !== true) state = 'unauthenticated-outcome';
          else if (!matchesOutcome(evidence, record, origin, request.operationId) ||
                   evidence.signature !== record.signature) state = 'outcome-mismatch';
          else state = 'duplicate-completed';
        }
      } else if (step.action === 'status' || step.action === 'sign') {
        if (typeof origin !== 'string' || origin.length === 0 ||
            !validOperationId(request.operationId) ||
            typeof request.keyId !== 'string' || request.keyId.length === 0 ||
            (step.action === 'sign' &&
              (!validBytes(request.data) || !validAlgorithm(request.algorithm))))
          state = 'invalid-request';
        else if (!validRetention(retention))
          state = 'invalid-retention';
        else if (!clockAvailable)
          state = step.action === 'status' ? 'unknown' : 'clock-unavailable';
        else if (!Array.isArray(selection.allowedOrigins) ||
                 !selection.allowedOrigins.includes(origin))
          state = step.action === 'status' ? 'unknown' : 'denied';
        else if (!validResolvedKey(selection) || request.keyId !== selection.keyId)
          state = step.action === 'status' ? 'unknown' : 'key-changed';
        else if (record) {
          if (!sameKey(selection, record))
            state = step.action === 'status' ? 'unknown' : 'key-changed';
          else if (step.action === 'sign' && !sameSignRequest(request, record))
            state = 'op-collision';
          else if (record.phase === 'reserved')
            state = step.action === 'status' ? 'unknown' : 'op-spent';
          else if (record.phase === 'dispatched' || record.phase === 'unresolved')
            state = 'unresolved';
          else if (record.phase === 'spent')
            state = step.action === 'status' ? 'unknown' : 'op-spent';
          else {
            state = 'completed';
            pageSignature = record.signature;
          }
        } else if (step.action === 'status') state = 'unknown';
        else if (!Number.isSafeInteger(latest + retention))
          state = 'clock-unavailable';
        else {
          // Resolve the effective provider/key, algorithm and bytes before any invocation.
          const admitted = {
            keyId: request.keyId, provider: selection.provider,
            keyIdentity: selection.keyIdentity,
            algorithm: structuredClone(request.algorithm), data: [...request.data],
            phase: 'reserved', signature: null
          };
          records.set(recordKey, admitted);
          const atInvoke = {...selection, ...structuredClone(step.beforeInvokeSelectionPatch ?? {})};
          const atInvokeAlgorithm = structuredClone(Object.hasOwn(step, 'beforeInvokeAlgorithm')
            ? step.beforeInvokeAlgorithm : request.algorithm);
          const atInvokeData = structuredClone(Object.hasOwn(step, 'beforeInvokeData')
            ? step.beforeInvokeData : request.data);
          if (step.crashBeforeDispatch === true) state = 'lost';
          else if (!Array.isArray(atInvoke.allowedOrigins) ||
              !atInvoke.allowedOrigins.includes(origin) ||
              !validResolvedKey(atInvoke) || !sameKey(atInvoke, admitted) ||
              atInvoke.keyId !== admitted.keyId ||
              !isDeepStrictEqual(atInvokeAlgorithm, admitted.algorithm) ||
              !validBytes(atInvokeData) ||
              !Buffer.from(atInvokeData).equals(Buffer.from(admitted.data))) {
            admitted.phase = 'spent';
            state = 'dispatch-mismatch';
          } else {
            // Write the dispatch marker before calling the external signer.
            admitted.phase = 'dispatched';
            if (step.crashAfterDispatchMarker === true) state = 'lost';
            else {
              invocations++;
              if (step.outcomeUnknown === true) {
                admitted.phase = 'unresolved';
                state = 'lost';
              } else {
                const outcomeAt = Object.hasOwn(step, 'outcomeAt') ? step.outcomeAt : latest;
                if (!observe(outcomeAt)) {
                  admitted.phase = 'unresolved';
                  state = 'clock-unavailable';
                } else {
                  const evidence = outcomeEvidence(step, admitted, origin, request.operationId);
                  if (evidence.authenticated !== true) {
                    admitted.phase = 'unresolved';
                    state = 'unauthenticated-outcome';
                  } else if (!matchesOutcome(evidence, admitted, origin, request.operationId)) {
                    admitted.phase = 'unresolved';
                    state = 'outcome-mismatch';
                  } else if (!Number.isSafeInteger(latest + retention)) {
                    admitted.phase = 'unresolved';
                    state = 'clock-unavailable';
                  } else {
                    admitted.signature = evidence.signature;
                    admitted.completedAt = latest;
                    admitted.resultDeadline = latest + retention;
                    admitted.phase = 'completed';
                    if (step.lost === true) state = 'lost';
                    else { state = 'completed'; pageSignature = admitted.signature; }
                  }
                }
              }
            }
          }
        }
      } else throw new Error(`Unknown remote action ${step.action}`);
      assert.equal(state, step.expect, `${vector.id}: ${step.action}`);
      if (step.exposes === true) {
        assert.equal(typeof pageSignature, 'string', `${vector.id}: missing result`);
        assert.match(pageSignature, /^[0-9a-f]{64}$/, vector.id);
        if (step.matchesOriginalSignature === true) {
          assert.match(vector.expectedSignatureHex, /^[0-9a-f]{64}$/, `${vector.id}: missing original signature fixture`);
          assert.equal(pageSignature, vector.expectedSignatureHex,
            `${vector.id}: recovered signature differs from the original signer output`);
        }
      } else assert.equal(pageSignature, null, `${vector.id}: result disclosure`);
    }
    assert.equal(invocations, vector.invocations, `${vector.id}: signing invocations`);
  }
  return corpus.cases.length;
}
