import assert from 'node:assert/strict';
import {element, selectCertificate} from './credinfo.mjs';
import {checkServiceInfo, isObject} from './serviceinfo.mjs';
import {checkSignRequest, httpStatus} from './signresult.mjs';

// The client reads the replies to its info and credentials/info requests (CSC API 2.2.0 sections 11.1 and 11.7) with their
// HTTP status. reply is the HTTP status and the parsed JSON body that came back, or null when no response arrived:
//   1. no response  null gives response-lost.
//   2. status       an integer from 100 to 599. A reply that is no object has no status, so it is refused here.
//   3. refusal      every status other than 200 is refused with its value and its body is not read, also when it would pass.
//                   CSC gives 200 to a successful request and 204 to one that returns no content (section 10). Both of these
//                   requests are made for their content, so only 200 is accepted, a rule of this profile.
//   4. body         checkServiceInfo or selectCertificate; the result passes through.
// A 200 says only that the service calls the request successful. It does not show that the contents are true or still
// current. The authentication of the server is not checked here.
// These two requests use no credential authorization and no signing key, so after a lost or refused response the client can
// send the request again. That is not so for signatures/signHash, whose reply has its own check and rules.
export function noBody(reply) {
  if (reply === null) return {result: 'response-lost'};
  if (typeof reply !== 'object' || !httpStatus(reply.status)) return {result: 'response-status-invalid'};
  return reply.status === 200 ? null : {result: 'response-refused', status: reply.status};
}

export function readServiceInfo(reply, signRequest) {
  return noBody(reply) ?? checkServiceInfo(reply.body, signRequest);
}

// The credentials/info request is checked before its reply:
//   1. form           an object.
//   2. credentialID   REQUIRED, a nonempty string. The body does not name the credential (section 11.7 has no such output),
//                     so the client itself keeps the reply with its request. This value is held.credentialID of the later checks.
//   3. certificates   when present, "none", "single" or "chain". A null is not an absent member.
//   4. certInfo, authInfo   when present, a Boolean. Only after certInfo true does the selection ask for
//                     cert/serialNumber and the validity check for cert/validFrom and cert/validTo.
// The other members are not read. The checks of validity, chain and result take the body alone as held.response. It must be
// the body of a 200 that this function read; those checks cannot see whether it is.
export function readCredentialInfo(infoRequest, reply, settings = {}) {
  if (!isObject(infoRequest)) return {result: 'request-malformed'};
  const has = k => Object.hasOwn(infoRequest, k);
  if (typeof infoRequest.credentialID !== 'string' || infoRequest.credentialID.length === 0) return {result: 'request-credential-invalid'};
  if (has('certificates') && !['none', 'single', 'chain'].includes(infoRequest.certificates)) return {result: 'request-certificates-invalid'};
  if (['certInfo', 'authInfo'].some(k => has(k) && typeof infoRequest[k] !== 'boolean')) return {result: 'request-member-invalid'};
  return noBody(reply) ?? selectCertificate(infoRequest, reply.body, settings);
}

const results = ['supported', 'selected', 'response-lost', 'response-status-invalid', 'response-refused', 'request-malformed',
  'request-credential-invalid', 'request-certificates-invalid', 'request-member-invalid'];

// Replays discovery-reply-cases.json over the bodies and requests of service-info-cases.json and credential-info-cases.json.
export function replayDiscoveryReplyCases(doc, serviceDoc, credentialDoc, resultDoc, ekuDoc, certKeyDoc) {
  const ids = new Set(), find = (d, id) => {const b = d.cases.find(x => x.id === id); assert(b, id); return b;};
  const held = find(resultDoc, 'accepted-ml-dsa-44');
  for (const c of doc.cases) {
    assert(!ids.has(c.id) && c.actor === 'client' && ['info', 'credentials/info'].includes(c.exchange), c.id);
    ids.add(c.id);
    const service = c.exchange === 'info', base = find(service ? serviceDoc : credentialDoc, c.base);
    const body = structuredClone(service ? base.info : base.response);
    if (!service && body?.cert?.certificates) body.cert.certificates = body.cert.certificates.map(x => element(x, certKeyDoc));
    const reply = c.bodyOfBase ? {...c.reply, body} : c.reply;
    const request = Object.hasOwn(c, 'wholeRequest') ? c.wholeRequest : {...(service ? base.signRequest : base.request), ...c.request};
    for (const k of c.requestWithout ?? []) {assert(Object.hasOwn(request, k), c.id); delete request[k];}
    const got = service ? readServiceInfo(reply, request) : readCredentialInfo(request, reply);
    assert.equal(got.result, c.expect, c.id);
    assert.equal(got.status, c.status, c.id);
    assert.equal(c.expect === 'response-refused', Number.isInteger(c.status), c.id);
    // A body that is read gives what the check of the body alone gives.
    if (!results.slice(2).includes(c.expect)) assert.deepEqual(got, service ? checkServiceInfo(reply.body, request) : selectCertificate(request, reply.body), c.id);
    if (c.then) {
      const later = {...held.held, request, response: reply.body, credentialID: request.credentialID};
      assert.equal(checkSignRequest(later, {...held.signRequest, credentialID: c.then.credentialID}).result, c.then.expect, c.id);
    }
  }
  // Values that JSON cannot write.
  const request = {credentialID: 'GX0112348'};
  assert.equal(readServiceInfo(undefined, {}).result, 'response-status-invalid', 'not JSON: info reply');
  assert.equal(readCredentialInfo(request, undefined).result, 'response-status-invalid', 'not JSON: credentials/info reply');
  assert.equal(readCredentialInfo(undefined, null).result, 'request-malformed', 'not JSON: request');
  for (const [members, expect] of [[{credentialID: new String('GX0112348')}, 'request-credential-invalid'], [{certificates: undefined}, 'request-certificates-invalid'],
    [{certInfo: undefined}, 'request-member-invalid'], [{authInfo: new Boolean(true)}, 'request-member-invalid']]) {
    assert.equal(readCredentialInfo({...request, ...members}, null).result, expect, 'not JSON: ' + Object.keys(members)[0]);
  }
  // The settings reach the certificate check: a purpose that the client permits, and the same certificate without the setting.
  const {settings, certificate} = find(ekuDoc, 'example-purpose-in-list'), base = find(credentialDoc, 'serial-number-absent-cert-info-false');
  const other = {status: 200, body: {...base.response, cert: {certificates: [ekuDoc.certificates[certificate.variant].der]}}};
  assert.equal(readCredentialInfo(request, other, settings).result, 'selected', 'settings');
  assert.equal(readCredentialInfo(request, other).result, 'eku-not-document-signing', 'no settings');
  for (const r of results) assert(doc.cases.some(c => c.expect === r), r);
  return doc.cases.length;
}
