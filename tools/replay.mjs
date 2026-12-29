import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {isDeepStrictEqual} from 'node:util';
import {canonicalBytes, selectedKeyEvidencePermits, supportedSigningTuple} from './algorithm.mjs';
import {validTime} from './remote.mjs';

const boundFields = [
  'service', 'audience', 'credentialID', 'authorizationRef', 'inputKind',
  'hashes', 'hashAlgorithmOID', 'signAlgo', 'signAlgoParams',
  'operationMode', 'validity_period', 'response_uri', 'policyEpoch'
];

const copy = value => structuredClone(value);
const sameServiceAudience = (left, right) => left.service === right.service &&
  left.audience === right.audience;
const sameScope = (left, right) => sameServiceAudience(left, right) &&
  left.authorizationMode === right.authorizationMode &&
  left.owner === right.owner;
const statusOf = record => {
  if (record.status === 'completed') return `completed:${record.result}`;
  return record.status === 'expired' ? 'unknown' : record.status;
};
const sameHashes = (left, right) => Array.isArray(left) && Array.isArray(right) &&
  left.length === right.length &&
  left.every((value, i) => {
    const a = canonicalBytes(value);
    const b = canonicalBytes(right[i]);
    return a !== null && b !== null && a.equals(b);
  });
// One value for a delivered outcome: its result and its signature octets.
const outcomeDigest = step => createHash('sha256')
  .update(JSON.stringify([step.result, step.signatureBytesHex ?? null])).digest('hex');
// SAD values issued for one authorization event, including renewals, identify that same event.
const sameBoundFields = (left, right, eventOf = ref => ref) => boundFields.every(
  field => field === 'hashes' ? sameHashes(left.hashes, right.hashes)
    : field === 'authorizationRef'
      ? eventOf(left.authorizationRef) !== null &&
        eventOf(left.authorizationRef) === eventOf(right.authorizationRef)
      : isDeepStrictEqual(left[field], right[field])
);

// CSC links digests either by `hashes` or by signatureCreationApproval `documentDigests`
// (CSC Data Model 8.2, 10.1); only a dtbsr digest is the exact signHash input.
function linkedDigests(authorization) {
  if (!Object.hasOwn(authorization, 'documentDigests'))
    return Array.isArray(authorization.hashes) ? authorization.hashes : null;
  const digests = authorization.documentDigests;
  if (authorization.hashes != null || !Array.isArray(digests) ||
      !digests.every(item => item !== null && typeof item === 'object' &&
        typeof item.hash === 'string' &&
        (!Object.hasOwn(item, 'hashType') || item.hashType === 'dtbsr') &&
        !Object.hasOwn(item, 'signed_props') && !Object.hasOwn(item, 'circumstantialData')))
    return null;
  return digests.map(item => item.hash);
}

const credentialGrants = ['credentials/authorize', 'oauth2/authorize:credential'];
// Members that only an approval object has, other than its digests, and the other entries of its array.
const approvalMembers = ['type', 'locations', 'otherDetails'];
// signatureQualifier is a string. It is a parameter of oauth2/authorize beside `hashes` (CSC API 8.2.2), but not one of credentials/authorize (11.8).
const qualifierRefused = authorization => Object.hasOwn(authorization, 'signatureQualifier') &&
  (authorization.grant !== 'oauth2/authorize:credential' || typeof authorization.signatureQualifier !== 'string');
// What an authorization of the form with `hashes` must have, whatever the request: otherwise no submission can use it.
const hashFormRefused = authorization => Object.hasOwn(authorization, 'documentDigests') ||
  approvalMembers.some(member => Object.hasOwn(authorization, member)) || qualifierRefused(authorization);
export const approvalTypes = ['https://cloudsignatureconsortium.org/2025/credential', 'credential'];

export function validClientId(value) {
  if (typeof value !== 'string' || !/^sc1:[A-Za-z0-9_-]{22}$/.test(value)) return false;
  const encoded = value.slice(4);
  const bytes = Buffer.from(encoded, 'base64url');
  return bytes.length === 16 && bytes.toString('base64url') === encoded;
}

function runCase(corpus, vector) {
  // This fixture flag separates negotiated wire polling from legacy internal status tests.
  const wireFixture = vector.wireFixture === true;
  assert.equal(wireFixture, vector.steps.some(step => step.action === 'poll'),
    `${vector.id} wire fixture boundary`);
  const request = copy(corpus.baseRequest);
  const authorization = {...copy(corpus.baseAuthorization), ...copy(vector.authorizationPatch ?? {})};
  if (vector.omitValidityPeriod === true) {
    delete request.validity_period;
    delete authorization.validity_period;
  }
  if (vector.omitHashAlgorithmOID === true) {
    delete request.hashAlgorithmOID;
    delete authorization.hashAlgorithmOID;
  }
  const baseCaller = copy(corpus.baseAuthenticatedCaller);
  let resolvedSelection = {...copy(corpus.baseSelection), ...copy(vector.selectionPatch ?? {})};
  let credentialStatus = Object.hasOwn(vector, 'initialCredentialStatus')
    ? vector.initialCredentialStatus : corpus.baseCredentialStatus;
  const selectedKeyEvidence = {...copy(corpus.baseSelectedKeyEvidence),
    ...copy(vector.selectedKeyPatch ?? {})};
  const serviceInfo = {...copy(corpus.baseServiceInfo), ...copy(vector.serviceInfoPatch ?? {})};
  if (vector.omitAsyncSupport === true) delete serviceInfo.asynchronousOperationMode;
  const capability = {...corpus.baseCapability, ...vector.capabilityPatch};
  let durable = {record: null, grantUse: [], revoked: false,
    issuedSads: [authorization.authorizationRef], currentSad: authorization.authorizationRef,
    authorizationExpiresAt: authorization.expiresAt,
    // The latest reading observed of the abstract step clock, in any state of that clock, and of state time in seconds, a clock of its own.
    latestTime: 1, latestStateTime: null};
  let clockAvailable = true;
  let stateTimeKnown = false;
  const algorithmPolicyConfig = {...copy(corpus.baseAlgorithmPolicy),
    ...copy(vector.algorithmPolicyPatch ?? {})};
  const algorithmPolicy = () => ({...algorithmPolicyConfig,
    stateTime: stateTimeKnown ? durable.latestStateTime : null});
  let invocations = 0;
  const eventOf = ref => durable.issuedSads.includes(ref) ? authorization.eventId : null;
  const bound = (left, right) => sameBoundFields(left, right, eventOf);
  const linked = linkedDigests(authorization);
  const authorizationView = () => ({...authorization, hashes: linked});

  // Takes one reading and says whether time is available with it. A value that is no time, or a reading earlier than the latest one, makes time
  // unavailable. A later reading counts in any state and erases the result whose deadline it has passed; only a recovery makes time available again.
  function observe(reading, recovery = false) {
    if (!validTime(reading) || reading < durable.latestTime) {
      clockAvailable = false;
      return false;
    }
    durable.latestTime = reading;
    const {record} = durable;
    if (record?.status === 'completed' && durable.latestTime > record.resultAvailableUntil) {
      record.status = 'expired';
      record.result = null;
      record.signatureBytesHex = null;
      record.resultAvailableUntil = null;
    }
    if (recovery) clockAvailable = true;
    return clockAvailable;
  }
  // State time decides only whether a new RSA operation may start, so a valid reading makes it known again without a recovery.
  function observeStateTime(reading) {
    stateTimeKnown = validTime(reading) && (durable.latestStateTime === null || reading >= durable.latestStateTime);
    if (stateTimeKnown) durable.latestStateTime = reading;
    return stateTimeKnown;
  }
  observeStateTime(Object.hasOwn(vector, 'stateTime') ? vector.stateTime : corpus.baseStateTime);
  const expired = () => durable.latestTime > durable.authorizationExpiresAt;
  // A completed result is not disclosed while time is unavailable.
  const withheld = record => record.status === 'completed' && !clockAvailable;
  const disclosedStatus = record => withheld(record) ? 'unknown' : statusOf(record);

  function callerFor(step) {
    return {...baseCaller, ...copy(step.callerPatch ?? {})};
  }

  function serviceSupports(candidate) {
    const params = candidate.signAlgoParams;
    const paramsSupported = params == null ||
      (typeof params === 'string' && params.length > 0 &&
        Array.isArray(serviceInfo.signAlgorithms?.algoParams) &&
        serviceInfo.signAlgorithms.algoParams.includes(params));
    return Array.isArray(serviceInfo.methods) &&
      serviceInfo.methods.includes('signatures/signHash') &&
      serviceInfo.methods.includes('signatures/signPolling') &&
      serviceInfo.asynchronousOperationMode === true &&
      Array.isArray(serviceInfo.signAlgorithms?.algos) &&
      serviceInfo.signAlgorithms.algos.includes(candidate.signAlgo) &&
      paramsSupported;
  }

  function submit(candidate, caller) {
    if (caller.authenticated !== true) return 'access-denied';
    if (capability.profile !== 'sc1' ||
        capability.evidence !== 'authenticated-service-policy' ||
        capability.boundary !== 'service' ||
        capability.durableReservation !== true ||
        capability.clientLookup !== true) return 'unsupported';
    // Server-generated responseID values stay outside the sc1: client-ID namespace.
    const responseIdPrefix = capability.responseIdPrefix ?? 'srv-';
    if (typeof responseIdPrefix !== 'string' || responseIdPrefix.length === 0 ||
        responseIdPrefix.startsWith('sc1:')) return 'unsupported';
    if (candidate.inputKind !== 'digest' || candidate.operationMode !== 'A' ||
        !Array.isArray(candidate.hashes) || candidate.hashes.length !== 1 ||
        !canonicalBytes(candidate.hashes[0]) || !validClientId(candidate.clientData)) return 'unsupported';
    if (caller.tokenScope !== 'service') return 'unsupported';
    if (!sameServiceAudience(candidate, caller)) return 'unauthorized';
    if (caller.authorizationMode !== 'user-specific' ||
        typeof caller.owner !== 'string' || caller.owner.length === 0 ||
        caller.owner !== authorization.owner) return 'unauthorized';
    const prior = durable.record;
    if (prior && sameScope(prior.caller, caller) &&
        prior.request.clientData === candidate.clientData) {
      if (!bound(prior.request, candidate)) return 'collision';
      return withheld(prior) ? 'clock-unavailable' : statusOf(prior);
    }
    if (!supportedSigningTuple(candidate, algorithmPolicy())) return 'unsupported';
    if (!serviceSupports(candidate)) return 'unsupported';
    if (credentialStatus !== 'enabled') return 'key-unavailable';
    const effectiveValidityPeriod = candidate.validity_period === undefined
      ? capability.defaultValidityPeriod : candidate.validity_period;
    if (!Number.isSafeInteger(effectiveValidityPeriod) ||
        effectiveValidityPeriod <= 0) return 'unsupported';
    // CSC lets the service policy declare a maximum validity_period; out-of-bounds values are rejected.
    // A default above the declared maximum is an inconsistent policy, also for a request that names its period.
    if (Object.hasOwn(capability, 'maxValidityPeriod') && Number.isSafeInteger(capability.maxValidityPeriod) &&
        Number.isSafeInteger(capability.defaultValidityPeriod) && capability.defaultValidityPeriod > capability.maxValidityPeriod) return 'unsupported';
    if (Object.hasOwn(capability, 'maxValidityPeriod') &&
        (!Number.isSafeInteger(capability.maxValidityPeriod) || capability.maxValidityPeriod <= 0 ||
         effectiveValidityPeriod > capability.maxValidityPeriod)) return 'unsupported';
    // A CSC authorization event that leaves another signature or an unlinked hash cannot bind one operation ID.
    // A credential authorization event from credentials/authorize or oauth2/authorize scope credential
    // (CSC API 8.1.4); creation, deletion or service-token-only grants carry no such event.
    if (!credentialGrants.includes(authorization.grant)) return 'unsupported';
    if (authorization.numSignatures !== 1 || typeof authorization.credentialID !== 'string' ||
        linked === null || linked.length !== 1 || qualifierRefused(authorization)) return 'unsupported';
    // RFC 9396: `type` fixes the object's meaning; `locations` restricts the audience by exact string.
    if (Object.hasOwn(authorization, 'documentDigests')) {
      // credentials/authorize has no parameter for an approval object (CSC API 11.8).
      if (authorization.grant !== 'oauth2/authorize:credential') return 'unsupported';
      if (!approvalTypes.includes(authorization.type)) return 'unsupported';
      // Other entries of the same authorization_details array (RFC 9396 section 2).
      const others = authorization.otherDetails ?? [];
      if (!Array.isArray(others) || !others.every(item => item !== null &&
            typeof item === 'object' && typeof item.type === 'string') ||
          others.some(item => approvalTypes.includes(item.type))) return 'unsupported';
      if (Object.hasOwn(authorization, 'locations')) {
        if (!Array.isArray(authorization.locations) ||
            !authorization.locations.every(item => typeof item === 'string')) return 'unsupported';
        if (!authorization.locations.includes(candidate.service)) return 'unauthorized';
      }
    } else if (hashFormRefused(authorization)) {
      // CSC API 8.2.2: `hashes` is not used beside authorization_details, so these members have no meaning without `documentDigests`.
      return 'unsupported';
    }
    if (durable.revoked || expired()) return 'unauthorized';
    if (!bound(candidate, authorizationView()) || candidate.authorizationRef !== durable.currentSad ||
        !isDeepStrictEqual(resolvedSelection, corpus.baseAuthorizationSelection)) return 'unauthorized';
    if (!selectedKeyEvidencePermits(candidate, selectedKeyEvidence, resolvedSelection))
      return 'key-incompatible';
    const eventId = eventOf(candidate.authorizationRef);
    if (durable.grantUse.some(use => sameScope(use.caller, caller) &&
        use.eventId === eventId)) return 'grant-spent';
    if (prior) return 'capacity-unavailable';
    if (!clockAvailable) return 'clock-unavailable';
    durable.grantUse.push({caller: copy(caller), eventId});
    durable.record = {request: copy(candidate), caller: copy(caller),
      selection: copy(resolvedSelection),
      effectiveValidityPeriod, responseID: `${responseIdPrefix}000001`,
      status: 'reserved', result: null};
    return 'reserved';
  }

  // Only the negotiated sc1 client-ID form is modeled; ordinary server-ID polling is unchanged.
  function profileClientPoll(step) {
    assert(wireFixture, 'poll is only modeled in a wire fixture');
    const caller = callerFor(step);
    if (caller.authenticated !== true)
      return {httpStatus: 401, body: {error: 'invalid_token'}};
    const unavailable = {httpStatus: 400, body: {error: 'invalid_request'}};
    if (capability.profile !== 'sc1' || capability.clientLookup !== true ||
        caller.tokenScope !== 'service' || caller.authorizationMode !== 'user-specific' ||
        typeof caller.owner !== 'string' || caller.owner.length === 0 ||
        Object.hasOwn(step, 'userID') ||
        (Object.hasOwn(step, 'clientData') && typeof step.clientData !== 'string') ||
        !validClientId(step.requestID)) return unavailable;
    const record = durable.record;
    if (!record || !sameScope(caller, record.caller) ||
        step.requestID !== record.request.clientData || record.status === 'expired' || withheld(record))
      return unavailable;
    if (record.status === 'completed') {
      assert.match(record.signatureBytesHex, /^(?:[a-f0-9]{2})+$/);
      return {httpStatus: 200, body: {
        signatures: [Buffer.from(record.signatureBytesHex, 'hex').toString('base64')]}};
    }
    if (record.status === 'reserved') return {httpStatus: 202, body: null};
    if (record.status === 'unresolved')
      return {httpStatus: 200, body: {outcomeState: 'unresolved'}};
    const stopped = ['authorization-revoked', 'authorization-expired',
      'service-unavailable', 'key-unavailable', 'boundary-mismatch', 'key-incompatible'];
    assert(stopped.includes(record.status) && invocations === 0,
      'not-invoked response requires durable pre-dispatch state');
    return {httpStatus: 200, body: {outcomeState: 'not-invoked'}};
  }

  function stepResult(step) {
    const record = durable.record;
    switch (step.action) {
      case 'submit': return submit({...request, ...copy(step.requestPatch ?? {})}, callerFor(step));
      case 'dispatch':
        if (!record || record.status !== 'reserved') return 'invalid-transition';
        if (durable.revoked) return (record.status = 'authorization-revoked');
        if (expired()) return (record.status = 'authorization-expired');
        if (!supportedSigningTuple(record.request, algorithmPolicy())) return (record.status = 'service-unavailable');
        if (!serviceSupports(record.request)) return (record.status = 'service-unavailable');
        if (credentialStatus !== 'enabled') return (record.status = 'key-unavailable');
        {
          const effective = {...record.request, ...copy(step.effectiveRequestPatch ?? {})};
          const selected = {...resolvedSelection, ...copy(step.effectiveSelectionPatch ?? {})};
          if (effective.clientData !== record.request.clientData ||
              !bound(effective, record.request) ||
              !supportedSigningTuple(effective, algorithmPolicy()) ||
              !isDeepStrictEqual(selected, record.selection)) return (record.status = 'boundary-mismatch');
          if (!selectedKeyEvidencePermits(effective, selectedKeyEvidence, selected))
            return (record.status = 'key-incompatible');
        }
        // Every other stop is judged first, so that it stays final. While time is unavailable the reservation is kept.
        if (!clockAvailable) return 'clock-unavailable';
        record.status = 'unresolved';
        invocations++;
        return 'unresolved';
      case 'complete': {
        if (!record) return 'invalid-transition';
        if (record.status !== 'unresolved' && record.status !== 'completed') return 'invalid-transition';
        if (step.authenticated !== true) return 'unauthenticated-result';
        if (step.resultBindingPatch) {
          const claimed = {...record.request, ...copy(step.resultBindingPatch)};
          if (claimed.clientData !== record.request.clientData ||
              !bound(claimed, record.request)) return 'outcome-mismatch';
        }
        if (step.resultSelectionPatch && !isDeepStrictEqual(
          {...record.selection, ...copy(step.resultSelectionPatch)}, record.selection)) return 'outcome-mismatch';
        if (Object.hasOwn(step, 'signatureBytesHex') &&
            (typeof step.signatureBytesHex !== 'string' ||
             !/^(?:[a-f0-9]{2})+$/.test(step.signatureBytesHex))) return 'outcome-mismatch';
        if (wireFixture && !Object.hasOwn(step, 'signatureBytesHex')) return 'outcome-mismatch';
        if (record.status === 'completed') return record.result === step.result &&
          record.signatureBytesHex === (step.signatureBytesHex ?? null)
          ? disclosedStatus(record) : 'immutable-result';
        // The first delivery that passes the checks above fixes the result, also when it cannot complete the operation yet. The same outcome can be
        // delivered again after a recovery. Retention starts at the reading of the completion.
        const delivered = outcomeDigest(step);
        record.outcomeDigest ??= delivered;
        if (record.outcomeDigest !== delivered) return 'immutable-result';
        if (!clockAvailable) return 'clock-unavailable';
        const availableUntil = durable.latestTime + record.effectiveValidityPeriod;
        if (!Number.isSafeInteger(availableUntil)) return 'deadline-unrepresentable';
        record.result = step.result;
        record.signatureBytesHex = step.signatureBytesHex ?? null;
        record.status = 'completed';
        record.resultAvailableUntil = availableUntil;
        record.outcomeDigest = null;
        return 'completed';
      }
      case 'lookup': {
        const caller = callerFor(step);
        if (caller.authenticated !== true) return 'access-denied';
        if (caller.tokenScope !== 'service') return 'unknown';
        if (!record) return 'unknown';
        if (!sameScope(caller, record.caller)) return 'unknown';
        if ((step.clientData ?? request.clientData) !== record.request.clientData) return 'unknown';
        return disclosedStatus(record);
      }
      case 'poll': return profileClientPoll(step);
      case 'responseID': return record ? record.responseID : null;
      case 'inspectDurable':
        return {status: record?.status, result: record?.result,
          signatureBytesHex: record?.signatureBytesHex,
          resultAvailableUntil: record?.resultAvailableUntil,
          clientData: record?.request.clientData,
          grantUses: durable.grantUse.length};
      case 'remap':
        resolvedSelection = {...resolvedSelection, ...copy(step.selectionPatch)};
        return 'selection-changed';
      case 'changeMaxValidityPeriod':
        capability.maxValidityPeriod = step.value;
        return 'policy-changed';
      case 'changeDefaultValidityPeriod':
        capability.defaultValidityPeriod = step.value;
        return 'policy-changed';
      case 'changeCredentialStatus':
        credentialStatus = step.status;
        return 'credential-status-changed';
      case 'changeSelectedKeyEvidence':
        Object.assign(selectedKeyEvidence, copy(step.selectedKeyPatch));
        return 'selected-key-evidence-changed';
      case 'changeServiceInfo':
        Object.assign(serviceInfo, copy(step.serviceInfoPatch));
        return 'service-info-changed';
      case 'cancel': {
        const caller = callerFor(step);
        if (caller.authenticated !== true) return 'access-denied';
        if (caller.tokenScope !== 'service' || !record || !sameScope(caller, record.caller)) return 'unknown';
        return disclosedStatus(record);
      }
      case 'restart':
        durable = copy(durable);
        return durable.record ? statusOf(durable.record) : 'unknown';
      case 'revoke': durable.revoked = true; return 'revoked';
      // CSC credentials/extendTransaction: a new SAD for the same event, never a new slot or digest.
      case 'renew': {
        const presented = Object.hasOwn(step, 'authorizationRef') ? step.authorizationRef : durable.currentSad;
        // CSC API 11.11: the SAD is of credentials/authorize or of an earlier renewal. No SAD is renewed for an authorization that is not for one signature over one digest.
        if (authorization.grant !== 'credentials/authorize' || authorization.numSignatures !== 1 || typeof authorization.credentialID !== 'string' ||
            linked === null || linked.length !== 1 || !canonicalBytes(linked[0]) || hashFormRefused(authorization) || !clockAvailable || presented !== durable.currentSad || durable.revoked || expired() ||
            (Object.hasOwn(step, 'hashes') && !sameHashes(step.hashes, linked)) ||
            typeof step.newRef !== 'string' || durable.issuedSads.includes(step.newRef)) return 'renewal-declined';
        if (Object.hasOwn(step, 'expiresAt')) {
          if (!Number.isSafeInteger(step.expiresAt) || step.expiresAt <= durable.latestTime) return 'renewal-declined';
          durable.authorizationExpiresAt = step.expiresAt;
        }
        durable.issuedSads.push(step.newRef);
        durable.currentSad = step.newRef;
        return 'renewed';
      }
      case 'setStateTime':
        return observeStateTime(step.stateTime) ? 'state-time-set' : 'state-time-unknown';
      case 'advance':
        return observe(step.now) ? 'time-advanced' : 'clock-unavailable';
      case 'clockUnavailable':
        clockAvailable = false;
        return 'clock-unavailable';
      case 'clockRecovered':
        return observe(step.now, true) ? 'clock-recovered' : 'clock-unavailable';
      default: throw new Error(`Unknown action ${step.action}`);
    }
  }

  for (const [index, step] of vector.steps.entries()) {
    const actual = stepResult(step);
    if (step.action === 'poll' || step.action === 'inspectDurable') {
      assert.deepEqual(actual, step.expect, `${vector.id} step ${index + 1}`);
      if (step.expectSignatureHex !== undefined) {
        const encoded = actual.body?.signatures?.[0];
        assert.equal(typeof encoded, 'string', `${vector.id} signature encoding`);
        const bytes = Buffer.from(encoded, 'base64');
        assert.equal(bytes.toString('hex'), step.expectSignatureHex, `${vector.id} signature bytes`);
        assert.equal(bytes.toString('base64'), encoded, `${vector.id} canonical base64`);
      }
    } else
      assert.equal(actual, step.expect, `${vector.id} step ${index + 1}`);
  }
  assert.equal(invocations, vector.invocations, `${vector.id} invocation count`);
}

export function replayCases(corpus) {
  assert.equal(corpus.format, 'synthetic-protected-signing-v1');
  assert.equal(new Set(corpus.cases.map(x => x.id)).size, corpus.cases.length);
  assert.match(corpus.sourceMessageHex, /^(?:[a-f0-9]{2})+$/);
  const digest = createHash('sha256').update(Buffer.from(corpus.sourceMessageHex, 'hex')).digest('base64');
  assert.deepEqual(corpus.baseRequest.hashes, [digest], 'source message digest');
  assert.equal(corpus.baseRequest.clientData, 'sc1:AAECAwQFBgcICQoLDA0ODw');
  for (const vector of corpus.cases) runCase(corpus, vector);
  return corpus.cases.length;
}
