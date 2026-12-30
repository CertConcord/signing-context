import assert from 'node:assert/strict';
import {isClockAction, trustedClock} from './origin.mjs';

// Capability claims of draft section 3, evaluated from the fields a host actually exposes.
const claims = ['raw-signing', 'ceremony-evidence', 'fixed-key-policy',
  'protected-authorization', 'same-operation-recovery', 'same-client-origin-recovery'];

// WebAuthn sign extension version 6: signByCredential selects keyHandle and tbs for the chosen
// credential; the assertion authenticates authenticator data holding the sig output, RP ID,
// UP/UV flags, and client data holding challenge and origin. Signing-key attestation fixes the
// key's UP/UV policy. Remote CryptoKeys: getRemoteKey returns a nonextractable CryptoKey with
// usages and optional keyId/expiresAt; subtle.sign returns a raw signature.
export function admittedClaims(host) {
  const admitted = new Set();
  if (host.kind === 'webauthn-sign-v6') {
    if (host.signingKeyRegistered === true) admitted.add('raw-signing');
    if (host.signingKeyRegistered === true && host.assertionVerified === true)
      admitted.add('ceremony-evidence');
    if (admitted.has('ceremony-evidence') && host.signingKeyAttestationVerified === true)
      admitted.add('fixed-key-policy');
  } else if (host.kind === 'remote-cryptokeys') {
    if (Array.isArray(host.usages) && host.usages.includes('sign')) admitted.add('raw-signing');
  } else if (host.kind === 'webauthn-sign-v6-amended') {
    // The proposed record avoids a second invocation within one credential and RP ID.
    // Another eligible origin under that RP ID can receive its status result before RP verification.
    for (const claim of admittedClaims({...host, kind: 'webauthn-sign-v6'})) admitted.add(claim);
  } else if (host.kind === 'webauthn-sign-v6-browser-reserved') {
    for (const claim of admittedClaims({...host, kind: 'webauthn-sign-v6'})) admitted.add(claim);
    if (admitted.has('ceremony-evidence') &&
        host.signingKeyAttestationVerified === true &&
        host.browserOriginTrusted === true && host.rpChallengeVerified === true &&
        host.durableReservation === true &&
        host.bothReleasePathsGated === true &&
        selectedBrowserRetention(host) && host.statusLookup === true)
      admitted.add('same-client-origin-recovery');
  } else if (host.kind === 'remote-cryptokeys-amended') {
    // Interface fields describe availability. Recovery additionally needs independently verified
    // execution-boundary evidence; these fixture booleans are not published WebKit fields.
    for (const claim of admittedClaims({...host, kind: 'remote-cryptokeys'})) admitted.add(claim);
    if (admitted.has('raw-signing') && typeof host.keyId === 'string' && host.keyId.length > 0 &&
        positiveUnsignedLong(host.operationRetention) && host.statusLookup === true &&
        host.verifiedOriginIsolation === true && host.verifiedResolvedKey === true &&
        host.verifiedAlgorithmInput === true && host.verifiedDurableDispatch === true &&
        host.verifiedNoReinvoke === true && host.verifiedOutcomeBinding === true &&
        host.verifiedClockRetention === true &&
        host.verifiedLookup === true &&
        host.verifiedTombstone === true)
      admitted.add('same-operation-recovery');
  }
  return admitted;
}

function positiveUnsignedLong(value) {
  return Number.isInteger(value) && value >= 1 && value <= 0xffffffff;
}

function selectedBrowserRetention(host) {
  if (typeof host.selectedRpId !== 'string' || host.selectedRpId.length === 0 ||
      typeof host.selectedCredentialId !== 'string' || host.selectedCredentialId.length === 0 ||
      typeof host.selectedKeyHandle !== 'string' || host.selectedKeyHandle.length === 0 ||
      !Array.isArray(host.attestedKeyRetentions)) return false;
  const matches = host.attestedKeyRetentions.filter(item =>
    item?.rpId === host.selectedRpId && item.credentialId === host.selectedCredentialId &&
    item.keyHandle === host.selectedKeyHandle);
  return matches.length === 1 && matches[0].verified === true &&
    positiveUnsignedLong(matches[0].retention) &&
    host.attestedOperationRetention === matches[0].retention;
}

function validRawArgs(value) {
  return Array.isArray(value) && value.length > 0 &&
    value.every(byte => Number.isInteger(byte) && byte >= 0 && byte <= 255);
}

function sameOptionalArgs(expected, observed) {
  const present = Object.hasOwn(expected, 'args');
  return present === Object.hasOwn(observed, 'args') &&
    (!present || (validRawArgs(expected.args) && validRawArgs(observed.args) &&
      Buffer.from(expected.args).equals(Buffer.from(observed.args))));
}

export function evaluateClaim(host, claim) {
  if (!claims.includes(claim)) return 'unknown-claim';
  return admittedClaims(host).has(claim) ? 'admitted' : 'rejected';
}

// Links a version 6 signature to one operation: the RP-issued challenge is the operation ID.
export function verifyWebauthnOutcome(op, outcome) {
  if (outcome.assertionVerified !== true) return 'unauthenticated-result';
  // The fields that name the operation must be there: two absent values are not equal.
  const named = key => typeof op[key] === 'string' && op[key].length > 0;
  if (outcome.type !== 'webauthn.get' || !named('rpId') || outcome.rpId !== op.rpId ||
      !named('origin') || outcome.origin !== op.origin) return 'scope-mismatch';
  if (!named('challenge') || outcome.challenge !== op.challenge) return 'operation-mismatch';
  if (!named('credentialId') || outcome.credentialId !== op.credentialId) return 'credential-mismatch';
  if (typeof outcome.authDataSig !== 'string' || outcome.authDataSig.length === 0 ||
      outcome.clientSig !== outcome.authDataSig) return 'signature-not-authenticated';
  if (!named('keyHandle') || outcome.verifiedWith?.keyHandle !== op.keyHandle ||
      !named('tbs') || outcome.verifiedWith?.tbs !== op.tbs ||
      !sameOptionalArgs(op, outcome.verifiedWith ?? {})) return 'input-mismatch';
  // Ordinary signature verification with locally supplied COSE arguments does not establish
  // which raw CBOR bytes reached the signer. These synthetic fields represent separately
  // verified, signer-authenticated evidence identifying the exact bytes.
  if (!Object.hasOwn(op, 'args') &&
      outcome.verifiedWith?.rawArgsBindingVerified === true &&
      Object.hasOwn(outcome.verifiedWith, 'authenticatedArgs'))
    return 'input-mismatch';
  if (Object.hasOwn(op, 'args') &&
      (outcome.verifiedWith?.rawArgsBindingVerified !== true ||
       !validRawArgs(outcome.verifiedWith?.authenticatedArgs) ||
       !Buffer.from(op.args).equals(Buffer.from(outcome.verifiedWith.authenticatedArgs))))
    return 'args-binding-unproven';
  if (outcome.flags?.up !== true || (op.keyPolicy?.uv === true && outcome.flags?.uv !== true))
    return 'policy-unmet';
  // Amended host: the authenticator echoes the bound op in the signed authenticator data. An op that was not requested contradicts the request,
  // and a requested one that is not valid identifies no operation.
  if (outcome.authDataOp !== op.operationId || Object.hasOwn(op, 'operationId') && !validOperationId(op.operationId))
    return 'operation-mismatch';
  return 'linked';
}

const validOperationId = value => typeof value === 'string' && /^(?:[0-9a-f]{2}){16,64}$/.test(value);

// Proposed key-boundary behavior for an amended host: one authenticated requester and credential
// scope binds an operation ID, key handle and exact input bytes within credential and RP ID.
// The observed origin is not a trusted authenticator input, so status never filters on it.
function runAmendedBoundary(vector, base) {
  const records = new Map();
  const tombstones = new Set();
  // Verified per-key attestation is separate from every signInputs request.
  const {attestedKeyRetentions: baseAttestations, ...baseRequest} = base;
  const attestations = Object.hasOwn(vector, 'attestedKeyRetentions') ?
    vector.attestedKeyRetentions : baseAttestations;
  function selectedRetention(request) {
    if (!Array.isArray(attestations)) return null;
    const matches = attestations.filter(item => item?.requester === request.requester &&
      item.credentialId === request.credentialId && item.kh === request.kh);
    return matches.length === 1 && matches[0].verified === true &&
      positiveUnsignedLong(matches[0].retention) ? matches[0].retention : null;
  }
  const clock = trustedClock(reading => {
    for (const [k, r] of records) if (reading >= r.expiresAt) { records.delete(k); tombstones.add(k); }
  });
  let invocations = 0;
  for (const step of vector.steps) {
    assert(!Object.hasOwn(step, 'exposes'), `${vector.id}: the authenticator alone gives a page nothing`);
    const request = {...baseRequest, ...structuredClone(step.requestPatch ?? {})};
    const scoped = request.requesterAuthenticated === true &&
      typeof request.requester === 'string' && request.requester.length > 0 &&
      typeof request.credentialId === 'string' && request.credentialId.length > 0;
    const key = JSON.stringify([request.requester, request.credentialId, request.op]);
    let actual;
    if (isClockAction(step.action)) actual = clock.act(step);
    else switch (step.action) {
      case 'sign':
        if (!scoped) actual = 'denied';
        else if (!validOperationId(request.op)) actual = 'invalid-op';
        else if (Object.hasOwn(request, 'args') && !validRawArgs(request.args)) actual = 'invalid-args';
        else if (tombstones.has(key)) actual = 'op-spent';
        else {
          const record = records.get(key);
          if (record) {
            if (record.kh !== request.kh || record.tbs !== request.tbs || !sameOptionalArgs(record, request))
              actual = 'op-collision';
            else actual = clock.available ? 'completed' : 'clock-unavailable';
          } else {
            const retention = selectedRetention(request);
            if (retention === null) actual = 'invalid-retention';
            else if (!Number.isSafeInteger(clock.latest + retention)) actual = 'deadline-unrepresentable';
            else if (!clock.available) actual = 'clock-unavailable';
            else {
              invocations++;
              const args = Object.hasOwn(request, 'args') ? {args: [...request.args]} : {};
              const sig = `sig:${request.kh}:${request.tbs}${Object.hasOwn(request, 'args')
                ? `:args=${Buffer.from(request.args).toString('hex')}` : ''}`;
              records.set(key, {kh: request.kh, tbs: request.tbs, ...args, sig,
                expiresAt: clock.latest + retention});
              actual = 'completed';
            }
          }
        }
        if (actual === 'completed' && step.lost === true) actual = 'lost';
        break;
      case 'status':
        if (!scoped || !validOperationId(request.op)) actual = 'unknown';
        // Without time the answer is the same for every operation, so no record is looked at.
        else if (!clock.available) actual = 'clock-unavailable';
        else {
          const record = records.get(key);
          actual = record ? `completed:${record.sig}` : 'unknown';
        }
        break;
      default: throw new Error(`Unknown boundary action ${step.action}`);
    }
    assert.equal(actual, step.expect, `${vector.id} ${step.action}`);
  }
  assert.equal(invocations, vector.invocations, `${vector.id} invocation count`);
}

// The status input of section 6.1 as the client receives it, before a credential is selected: {ceremony, allowCredentials, statusByCredential} with the
// credential IDs as texts, and generateKey or signByCredential when the request also has one. The rules, in this order: the ceremony is an authentication;
// neither other input is there; the list is not empty and names each credential once, the map is an object; the map has one entry for each credential of the
// list and no other. The IDs are compared as texts, and the values of the map are not read.
export function checkStatusInputs(request) {
  if (request?.ceremony !== 'authentication') return 'status-inputs-ceremony';
  if (request.generateKey !== undefined || request.signByCredential !== undefined) return 'status-inputs-combined';
  const {allowCredentials: listed, statusByCredential: map} = request;
  if (!Array.isArray(listed) || listed.length === 0 || !Array.from(listed).every(id => typeof id === 'string' && id.length > 0) ||
      new Set(listed).size !== listed.length || typeof map !== 'object' || map === null || Array.isArray(map)) return 'status-inputs-invalid';
  const named = new Set(Object.keys(map));
  return named.size === listed.length && listed.every(id => named.has(id)) ? 'status-inputs-accepted' : 'status-inputs-credential-mismatch';
}

// RP-side operation state for a stateless authenticator: each challenge is one operation.
function runCeremony(vector) {
  const ops = new Map();
  let invocations = 0;
  const results = [];
  for (const step of vector.steps) {
    let actual;
    const op = ops.get(step.challenge);
    switch (step.action) {
      case 'begin':
        if (op) actual = 'challenge-spent';
        else {
          ops.set(step.challenge, {...structuredClone(vector.operation), challenge: step.challenge,
            status: 'unresolved', sig: null});
          invocations++;
          actual = 'unresolved';
        }
        break;
      case 'deliver': {
        if (!op) { actual = 'unknown'; break; }
        const verdict = verifyWebauthnOutcome(op,
          {...structuredClone(vector.outcome), challenge: step.challenge, ...structuredClone(step.outcomePatch ?? {})});
        const sig = step.outcomePatch?.authDataSig ?? vector.outcome.authDataSig;
        if (verdict !== 'linked') actual = verdict;
        else if (op.status === 'completed')
          actual = op.sig === sig ? 'completed' : 'reuse-detected';
        else { op.status = 'completed'; op.sig = sig; actual = 'completed'; }
        break;
      }
      case 'lookup':
        actual = op ? op.status : 'unknown';
        break;
      default: throw new Error(`Unknown host action ${step.action}`);
    }
    results.push(actual);
    assert.equal(actual, step.expect, `${vector.id} ${step.action}`);
  }
  assert.equal(invocations, vector.invocations, `${vector.id} invocation count`);
  return results;
}

export function replayHostCases(corpus) {
  assert.equal(corpus.format, 'synthetic-host-mapping-v1');
  assert.equal(new Set(corpus.cases.map(x => x.id)).size, corpus.cases.length);
  for (const vector of corpus.cases) {
    if (vector.kind === 'claim') {
      const host = {...structuredClone(corpus.hosts[vector.host]), ...structuredClone(vector.hostPatch ?? {})};
      assert.equal(evaluateClaim(host, vector.claim), vector.expect, vector.id);
    } else if (vector.kind === 'outcome') {
      const outcome = {...structuredClone(corpus.baseOutcome), ...structuredClone(vector.outcomePatch ?? {})};
      const op = {...structuredClone(corpus.baseOperation), ...structuredClone(vector.operationPatch ?? {})};
      assert.equal(verifyWebauthnOutcome(op, outcome), vector.expect, vector.id);
    } else if (vector.kind === 'boundary') {
      runAmendedBoundary(vector, corpus.amendedBoundary);
    } else if (vector.kind === 'ceremony') {
      runCeremony({...vector, operation: {...corpus.baseOperation, ...vector.operationPatch}, outcome: {...corpus.baseOutcome, ...vector.outcomePatch}});
    } else throw new Error(`Unknown host case kind ${vector.kind}`);
  }
  return corpus.cases.length;
}
