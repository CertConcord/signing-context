import {sameInput, trustedClock} from './origin.mjs';

// Sections 6.1 and 6.1.1 with a browser and an authenticator that read different clocks. Each has its own object with its own clock, and the browser knows of the
// authenticator only the answers that it gets. origin.mjs has one clock for both and looks into the records of the authenticator instead.
// It also differs in this: there a result that the check before the dispatch sees is refused each time and leaves the reservation, and here it spends the reservation.
// This model takes the credential fields and the period of retention as given; origin.mjs checks them.
// The model runs one call at a time, so it does not show two calls for one reservation.
// An answer is the authenticator extension output: {-1: value} for an error, and {6: sig, 9: op} for a signature of a bound operation.
export const opUnknown = 9, opCollision = 10, retryLater = 11;
const longest = 0xffff;
const head = n => n < 24 ? [0x40 + n] : n < 256 ? [0x58, n] : n <= longest ? [0x59, n >> 8, n & 0xff] : [0x5a, n >>> 24, n >>> 16 & 0xff, n >>> 8 & 0xff, n & 0xff];
const byteString = bytes => [Buffer.from(head(bytes.length)), bytes];
export const errorAnswer = value => Buffer.from([0xa1, 0x20, value]);
export const signatureAnswer = (sig, op) => Buffer.concat([Buffer.from([0xa2, 0x06]), ...byteString(sig), Buffer.from([0x09]), ...byteString(op)]);

// {error}, {sig} or, for no answer and for one that cannot be read, null. A signature answer has to be the one encoding of its signature and of this operation.
export function readAnswer(answer, op) {
  if (!answer) return null;
  if (answer.length === 3 && answer[0] === 0xa1 && answer[1] === 0x20 && answer[2] < 24) return {error: answer[2]};
  const tail = signatureAnswer(Buffer.alloc(0), op).length - 3;
  for (const size of [1, 2, 3]) {
    const sig = answer.subarray(2 + size, answer.length - tail);
    if (sig.length > 0 && sig.length <= longest && answer.equals(signatureAnswer(sig, op))) return {sig};
  }
  return null;
}

// What the authenticator gets of a reservation is a copy.
const given = bound => [Buffer.from(bound.op), structuredClone(bound.request)];
const known = origin => typeof origin === 'string' && origin.length > 0;

export class Authenticator {
  constructor(retention, key) {
    Object.assign(this, {retention, key, keyUses: 0, records: new Map()});
    this.clock = trustedClock(now => {
      for (const held of this.records.values()) if (held.sig && now >= held.expiresAt) held.sig = null;
    });
  }
  // The operation is scoped to the credential and the RP ID. A record without sig is a tombstone.
  name(op, request) {return JSON.stringify([request.rpId, request.credentialId, op.toString('hex')]);}
  sign(op, request) {
    const held = this.records.get(this.name(op, request));
    if (held) {
      if (!held.sig) return errorAnswer(opUnknown);
      if (!sameInput(held.request, request)) return errorAnswer(opCollision);
      return this.clock.available ? signatureAnswer(held.sig, op) : errorAnswer(retryLater);
    }
    const expiresAt = this.clock.latest + this.retention;
    // Section 6.1 has no value for this refusal, so the browser gets nothing that it can read.
    if (!Number.isSafeInteger(expiresAt)) return null;
    if (!this.clock.available) return errorAnswer(retryLater);
    // The record stands before the key is used, so that a call that gives no signature leaves one without sig and is not repeated.
    const record = {request: structuredClone(request), sig: null, expiresAt};
    this.records.set(this.name(op, request), record);
    this.keyUses++;
    let made = null;
    try {made = this.key(request);} catch {}
    // The call took time: the deadline may be reached, or the time may be gone. The value 11 says that this request did not use the key, so it is no answer here.
    if (this.clock.latest >= expiresAt) return errorAnswer(opUnknown);
    // Only a nonempty Buffer is a signature.
    if (!Buffer.isBuffer(made) || made.length === 0) return null;
    const sig = Buffer.from(made);
    record.sig = sig;
    return this.clock.available ? signatureAnswer(sig, op) : null;
  }
  // Without time the answer is the same for every operation, so the time is looked at before the records.
  status(op, request) {
    if (!this.clock.available) return errorAnswer(retryLater);
    const held = this.records.get(this.name(op, request));
    return held?.sig ? signatureAnswer(held.sig, op) : errorAnswer(opUnknown);
  }
}

// ask has check, status and sign; each takes the operation and the request and gives the answer of the authenticator, or null. check and status are the same request
// to the authenticator. A result has a state and, if the page gets a signature, sig.
export class Browser {
  constructor(retention, ask) {
    Object.assign(this, {retention, ask, records: new Map()});
    this.clock = trustedClock(now => {
      for (const bound of this.records.values()) if (['dispatched', 'completed'].includes(bound.phase) && now >= bound.expiresAt) bound.phase = 'spent';
    });
  }
  // An operation that the browser holds is not reserved again, and none without an origin that the browser knows or with an identifier that is not of 16 to 64 octets.
  reserve(op, origin, request) {
    if (!known(origin) || op.length < 16 || op.length > 64 || this.records.has(op.toString('hex'))) return {state: 'invalid-reservation'};
    this.records.set(op.toString('hex'), {op: Buffer.from(op), origin, request: structuredClone(request), phase: 'reserved', expiresAt: null});
    return {state: 'reserved'};
  }
  // kind is sign or status. interrupted: the browser stops before it has stored that the dispatch mark is gone, and the page gets nothing.
  ceremony(kind, {op, origin, challenge, request, interrupted}) {
    const bound = this.records.get(op.toString('hex')), sign = kind === 'sign', initial = challenge.equals(op);
    if (!known(origin)) return {state: 'origin-denied'};
    if (!bound) return {state: 'unknown-binding'};
    if (bound.origin !== origin) return {state: 'origin-denied'};
    if (['rpId', 'credentialId', 'keyHandle'].some(k => bound.request[k] !== request[k])) return {state: 'scope-mismatch'};
    if (sign && !sameInput(bound.request, request)) return {state: 'input-mismatch'};
    // The first dispatch has the challenge that is the operation ID, also when it is repeated after the value 11; a status request has a fresh one.
    const undispatched = bound.phase === 'reserved';
    if (sign ? undispatched && !initial : initial) return {state: 'challenge-mismatch'};
    if (undispatched && !sign) return {state: 'unknown'};
    if (undispatched) return this.dispatch(bound, interrupted);
    if (bound.phase === 'spent') return this.over(sign);
    return this.again(bound, sign);
  }
  dispatch(bound, interrupted) {
    const check = readAnswer(this.ask.check(...given(bound)), bound.op);
    // A result that is not from this browser ends the reservation, before the page gets the answer.
    if (check?.sig) {
      bound.phase = 'spent';
      return {state: 'foreign-result'};
    }
    // Without time the authenticator cannot say whether there is a result. Nothing was dispatched, so there is no mark to remove, and the reservation stays.
    if (check?.error === retryLater) return {state: 'retry-later'};
    // op-unknown says that there is no result now. Another client can still sign before the request below, and an authenticator that follows an earlier text
    // gives op-unknown without time too.
    if (check?.error !== opUnknown) return {state: 'check-failed'};
    const expiresAt = this.clock.latest + this.retention;
    if (!Number.isSafeInteger(expiresAt)) {
      bound.phase = 'spent';
      return {state: 'deadline-unrepresentable'};
    }
    if (!this.clock.available) return {state: 'clock-unavailable'};
    Object.assign(bound, {phase: 'dispatched', expiresAt});
    const got = readAnswer(this.ask.sign(...given(bound)), bound.op);
    if (got?.sig) return this.release(bound, got.sig, true);
    if (bound.phase === 'spent') return this.over(true);
    if (got?.error === retryLater) {
      // Only the answer to the call that wrote the mark removes it, and the next dispatch gets a deadline of its own.
      if (interrupted) return {state: 'unresolved'};
      Object.assign(bound, {phase: 'reserved', expiresAt: null});
      return {state: 'retry-later'};
    }
    // After op-collision too: the authenticator holds a record of another input, so this operation never gets a signature of its own.
    if ([opUnknown, opCollision].includes(got?.error)) {
      bound.phase = 'spent';
      return this.over(true);
    }
    return {state: 'unresolved'};
  }
  // An unresolved operation is only looked up. The retry of a completed one goes to the authenticator, which holds the record. The value 11 changes no record here.
  again(bound, sign) {
    const unresolved = bound.phase === 'dispatched';
    if (!this.clock.available) return unresolved ? {state: 'unresolved'} : this.withheld(sign);
    const got = readAnswer(this.ask[sign && !unresolved ? 'sign' : 'status'](...given(bound)), bound.op);
    if (got?.sig) return this.release(bound, got.sig, sign);
    if (bound.phase === 'spent') return this.over(sign);
    if (unresolved) return {state: 'unresolved'};
    if (!sign) return {state: 'unknown'};
    if (got?.error === retryLater) return {state: 'retry-later'};
    // After op-collision too: the input is the reserved one, so the record of the authenticator is of another input.
    if (![opUnknown, opCollision].includes(got?.error)) return {state: 'unanswered'};
    bound.phase = 'spent';
    return this.over(true);
  }
  // The clock of the browser is read again before the page gets the signature.
  release(bound, sig, sign) {
    if (bound.phase === 'spent') return this.over(sign);
    bound.phase = 'completed';
    return this.clock.available ? {state: 'completed', sig} : this.withheld(sign);
  }
  over(sign) {return {state: sign ? 'spent' : 'unknown'};}
  withheld(sign) {return {state: sign ? 'clock-unavailable' : 'unknown'};}
}
