import assert from 'node:assert/strict';

// Capability claims of draft section 3, evaluated from the fields a host actually exposes.
const claims = ['raw-signing', 'ceremony-evidence', 'fixed-key-policy',
  'protected-authorization', 'same-operation-recovery'];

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
  }
  return admitted;
}

export function evaluateClaim(host, claim) {
  if (!claims.includes(claim)) return 'unknown-claim';
  return admittedClaims(host).has(claim) ? 'admitted' : 'rejected';
}

// Links a version 6 signature to one operation: the RP-issued challenge is the operation ID.
export function verifyWebauthnOutcome(op, outcome) {
  if (outcome.assertionVerified !== true) return 'unauthenticated-result';
  if (outcome.type !== 'webauthn.get' || outcome.rpId !== op.rpId ||
      outcome.origin !== op.origin) return 'scope-mismatch';
  if (outcome.challenge !== op.challenge) return 'operation-mismatch';
  if (outcome.credentialId !== op.credentialId) return 'credential-mismatch';
  if (typeof outcome.authDataSig !== 'string' || outcome.authDataSig.length === 0 ||
      outcome.clientSig !== outcome.authDataSig) return 'signature-not-authenticated';
  if (outcome.verifiedWith?.keyHandle !== op.keyHandle ||
      outcome.verifiedWith?.tbs !== op.tbs) return 'input-mismatch';
  if (outcome.flags?.up !== true || (op.keyPolicy?.uv === true && outcome.flags?.uv !== true))
    return 'policy-unmet';
  return 'linked';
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
      assert.equal(verifyWebauthnOutcome(corpus.baseOperation, outcome), vector.expect, vector.id);
    } else if (vector.kind === 'ceremony') {
      runCeremony({...vector, operation: corpus.baseOperation, outcome: corpus.baseOutcome});
    } else throw new Error(`Unknown host case kind ${vector.kind}`);
  }
  return corpus.cases.length;
}
