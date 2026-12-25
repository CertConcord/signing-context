import assert from 'node:assert/strict';
import {parameterSets} from './mu.mjs';

// Before the client obtains the authorization for a pure ML-DSA signatures/signHash request and submits it, it checks that
// the info response of the service (CSC API 2.2.0 section 11.1) supports the request. signRequest is that request; the
// check reads its signAlgo and operationMode under the names that signatures/signHash gives them. The checks run in this order:
//   1. info         an object with methods, a REQUIRED array of strings.
//   2. signHash     methods lists "signatures/signHash". Every method other than info is OPTIONAL for a service.
//   3. request      signRequest is an object, or the result is request-malformed; authorization-cases.json has its cases.
//                   operationMode is "A", "S" or absent, which means "S"; then signAlgo is an ML-DSA identifier of RFC 9881
//                   and signAlgoParams and hashAlgorithmOID are absent. This check serves pure ML-DSA only.
//   4. mode "A"     asynchronousOperationMode, when present, is a Boolean, as the value column says although the
//                   description puts true in quotation marks. It must be true; absent means false. methods must also list
//                   "signatures/signPolling": this is a rule of this profile, because no other method returns the outcome.
//                   A request of mode "S" does not read this member.
//   5. algorithm    signAlgorithms is a REQUIRED object whose algos, a REQUIRED array of strings, lists signAlgo.
// Members are compared as exact strings. Not checked: specs, which is the API version that the service names, algoParams,
// which a pure ML-DSA request does not use, and every other member.
// Supported is what the service says about itself, and it can be out of date. It uses nothing up and guarantees nothing:
// the service still decides at admission and at key invocation, the result says nothing about the profile of section 4 of
// the draft, and the client reads each response with the check of its exchange. The check is made before submission only; an
// info response read later does not change how the outcome of a submitted request is read.
// This function takes the body alone. readServiceInfo in discovery.mjs reads the HTTP status first.
const strings = a => Array.isArray(a) && a.every(x => typeof x === 'string');
export const isObject = o => o !== null && typeof o === 'object' && !Array.isArray(o);

export function checkServiceInfo(info, signRequest) {
  if (!isObject(info) || !strings(info.methods)) return {result: 'service-info-malformed'};
  if (!info.methods.includes('signatures/signHash')) return {result: 'method-unsupported'};
  if (!isObject(signRequest)) return {result: 'request-malformed'};
  const mode = Object.hasOwn(signRequest, 'operationMode') ? signRequest.operationMode : 'S';
  if (mode !== 'A' && mode !== 'S') return {result: 'request-mode-invalid'};
  if (!parameterSets.has(signRequest.signAlgo) || Object.hasOwn(signRequest, 'signAlgoParams') || Object.hasOwn(signRequest, 'hashAlgorithmOID')) return {result: 'request-algorithm-invalid'};
  if (mode === 'A') {
    const asynchronous = Object.hasOwn(info, 'asynchronousOperationMode') ? info.asynchronousOperationMode : false;
    if (typeof asynchronous !== 'boolean') return {result: 'service-info-malformed'};
    if (!asynchronous) return {result: 'asynchronous-unsupported'};
    if (!info.methods.includes('signatures/signPolling')) return {result: 'method-unsupported'};
  }
  if (!isObject(info.signAlgorithms) || !strings(info.signAlgorithms.algos)) return {result: 'service-info-malformed'};
  if (!info.signAlgorithms.algos.includes(signRequest.signAlgo)) return {result: 'algorithm-unsupported'};
  return {result: 'supported'};
}

const results = ['supported', 'service-info-malformed', 'method-unsupported', 'request-mode-invalid', 'request-algorithm-invalid',
  'asynchronous-unsupported', 'algorithm-unsupported'];

export function replayServiceInfoCases(doc) {
  const ids = new Set();
  for (const c of doc.cases) {
    assert(!ids.has(c.id) && c.actor === 'client', c.id);
    ids.add(c.id);
    assert.equal(checkServiceInfo(c.info, c.signRequest).result, c.expect, c.id);
  }
  // Values that JSON cannot write.
  const {info, signRequest} = doc.cases.find(c => c.expect === 'supported');
  assert.equal(checkServiceInfo(undefined, signRequest).result, 'service-info-malformed', 'not JSON: info');
  assert.equal(checkServiceInfo({...info, asynchronousOperationMode: new Boolean(true)}, signRequest).result, 'service-info-malformed', 'not JSON: asynchronousOperationMode');
  assert.equal(checkServiceInfo({...info, asynchronousOperationMode: undefined}, signRequest).result, 'service-info-malformed', 'not JSON: asynchronousOperationMode undefined');
  for (const form of [[], () => {}]) {
    assert.equal(checkServiceInfo({...info, signAlgorithms: Object.assign(form, info.signAlgorithms)}, signRequest).result, 'service-info-malformed', 'not JSON: signAlgorithms');
  }
  for (const r of results) assert(doc.cases.some(c => c.expect === r), r);
  return doc.cases.length;
}
