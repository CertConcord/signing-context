import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {algorithmProtectionResults, checkAlgorithmProtection} from './algorithmprotection.mjs';
import {certifiedKey} from './certkey.mjs';
import {checkCmsInput, heldDocument} from './cms.mjs';
import {externalMu, parameterSets, verifyPure} from './mu.mjs';
import {validClientId} from './replay.mjs';
import {isObject} from './serviceinfo.mjs';
import {checkSigningCertificate, signingCertificateResults} from './signingcert.mjs';
import {checkValidity} from './validity.mjs';

// The client accepts the bytes of a completed one-hash signatures/signHash result (CSC API 2.2.0 section 11.13) only
// against what it held when it submitted the request: the credentials/info response it selected from, the trusted time
// of its validity check before submission, and the document bytes. A credentials/info response read later replaces none
// of them, and a signature that arrives after notAfter is not refused by this check. The checks run in this order:
//   1. held state   selection, certified key and validity before submission (checkValidity); results pass through.
//                   Then the held document is a string in canonical base64 (heldDocument of cms.mjs), or the result is
//                   document-malformed. Then, when held.cms is there, the document is what CMS has ML-DSA sign (checkCmsInput of cms.mjs); results pass through.
//   2. request      hashes is one entry equal to the external μ of the held document under the selected key with the
//                   empty context (RFC 9881 Appendix D).
//   3. algorithm    signAlgo is the algorithm of the selected key, and hashAlgorithmOID and signAlgoParams are absent.
//                   This check serves pure ML-DSA only, not the RSA exception of the draft.
//   4. mode         operationMode is "A", "S" or absent, which CSC defines as "S" (section 11.13).
//   5. response     outcomeState, when present, is exactly "unresolved" or "not-invoked" and there is no signatures
//                   member, not even null; it stays under the draft's outcome rules, also beside a responseID. No
//                   signature is read before this. Then signatures absent or null: in mode "A" a responseID that is a
//                   string of at least one character means that the service accepted the request, any other responseID is
//                   malformed, and without one signatures is missing; in mode "S" a responseID does not count.
//                   Otherwise signatures is an array of exactly one string, and a responseID beside it is not read,
//                   because signatures/signPolling (section 11.15) returns signatures for a request of mode "A".
//   6. encoding     the string length and padding are those of standard base64 for the signature size, checked
//                   before decoding; then the string is canonical (no other characters, no nonzero unused bits).
//   7. signature    pure ML-DSA verification of the held document under the selected key, which is Signμ over μ.
//   8. certificate  when held.cms states signed attributes, the certificate that they name is the selected one (checkSigningCertificate of signingcert.mjs).
//   9. algorithms   then too, the algorithm identifiers that they copy are the stated digest and the selected key (checkAlgorithmProtection of algorithmprotection.mjs).
// A pending response does not show that the key was or will be used; the client polls and does not sign again. Not checked:
// the HTTP status, whether the responseID is the one of an earlier response, and the credentialID of the request.
// acceptResult reads a body alone. A client reads the response to signatures/signHash with acceptSignHash, which calls
// acceptResult for the body, and the answer to signatures/signPolling with acceptPoll, which shares steps 1 to 4 and 6 to 9
// and has its own rules for the body.
// A refused or missing result does not show that the service did not sign: the authorization can be spent, and the
// client follows the draft's lookup and retry rules instead of sending a new signing request because of the refusal.
// Acceptance covers the returned bytes only; it does not show sole control, consent or the time of the signature.
// Padded standard base64 of n bytes: 4 * ceil(n / 3) characters ending in exactly (3 - n % 3) % 3 padding characters.
const shaped = (s, n) => {
  const pad = (3 - n % 3) % 3, body = s.length - pad;
  return s.length === 4 * Math.ceil(n / 3) && !s.slice(0, body).includes('=') && s.slice(body) === '='.repeat(pad);
};
const outcomeStates = ['unresolved', 'not-invoked'];
// The results of steps 8 and 9, which come only when nothing else is wrong.
export const attributeResults = new Set([...signingCertificateResults, ...algorithmProtectionResults]);
const canonical = s => Buffer.from(s, 'base64').toString('base64') === s;

// latest is a credentials/info response read after submission and arrivedAt the time the result arrived. Both are
// accepted as arguments and never used: the held response and the time of the check before submission decide.
// held.settings holds the client settings of that check (the permitted purposes), never a value from the service.
export function acceptResult(held, signRequest, signResponse, latest, arrivedAt) {
  const r = heldRequest(held, signRequest);
  if (r.result) return r;
  if (signResponse === null || typeof signResponse !== 'object' || Array.isArray(signResponse)) return {result: 'signatures-missing'};
  if (Object.hasOwn(signResponse, 'outcomeState')) {
    return {result: outcomeStates.includes(signResponse.outcomeState) && !Object.hasOwn(signResponse, 'signatures') ? 'outcome-state' : 'outcome-state-invalid'};
  }
  if (!Object.hasOwn(signResponse, 'signatures') || signResponse.signatures === null) {
    if (r.mode !== 'A' || !Object.hasOwn(signResponse, 'responseID')) return {result: 'signatures-missing'};
    const id = signResponse.responseID;
    return {result: typeof id === 'string' && id.length > 0 ? 'response-pending' : 'response-id-malformed'};
  }
  return readSignatures(r, signResponse.signatures);
}

export const httpStatus = s => Number.isInteger(s) && s >= 100 && s <= 599;

const nonempty = s => typeof s === 'string' && s.length > 0;
const sameCredential = (held, signRequest) => nonempty(signRequest.credentialID) && signRequest.credentialID === held.credentialID;

// The client checks a pure ML-DSA signatures/signHash request (CSC API 2.2.0 section 11.13) before it obtains the
// authorization for it and submits it. held is what the checks of the result use, so a request that is ready passes their
// steps on the held state and request as long as neither changes. The checks run in this order:
//   1. form         signRequest is an object.
//   2. held state and request   steps 1 to 4 above, with the external mu computed from the certified key and the document;
//                   results pass through.
//   3. credentialID REQUIRED in the request: a nonempty string equal to held.credentialID.
//   4. clientData   OPTIONAL, a string of any content in both modes. When the client sets held.clientIdLookup to true, a
//                   request of mode "A" must carry a valid client ID of the form "sc1:"; this is a rule of the profile in
//                   section 4 of the draft, not of CSC. A request of mode "S" is not polled, so the setting is not read.
//   5. mode "A"     validity_period, when present, is a positive integer of milliseconds, and response_uri, when present,
//                   a nonempty string. CSC says that both are ignored when the mode is not "A", so they are not read then.
//   6. attributes   steps 8 and 9 above, last, so that every other result stays as it is without them.
// Ready says only that the client's own request is consistent. It does not show that the service accepts the request or
// that it signs the mu that was sent and applies Sign-mu to it, and the client still reads each response with the check of
// its exchange. Not checked: whether clientData is fresh and unpredictable, which one request cannot show; a maximum
// validity_period that the service declares, which the service enforces; whether response_uri is a URI and where it leads;
// and the SAD, whose use the authorization check covers.
export function checkSignRequest(held, signRequest) {
  if (!isObject(signRequest)) return {result: 'request-malformed'};
  const r = heldRequest(held, signRequest);
  if (r.result) return r;
  if (!sameCredential(held, signRequest)) return {result: 'request-credential-mismatch'};
  const has = k => Object.hasOwn(signRequest, k);
  if (r.mode === 'A' && held.clientIdLookup === true) {
    if (!validClientId(signRequest.clientData)) return {result: 'client-id-invalid'};
  } else if (has('clientData') && typeof signRequest.clientData !== 'string') return {result: 'client-data-invalid'};
  if (r.mode === 'A') {
    if (has('validity_period') && !(Number.isSafeInteger(signRequest.validity_period) && signRequest.validity_period > 0)) return {result: 'validity-period-invalid'};
    if (has('response_uri') && !nonempty(signRequest.response_uri)) return {result: 'response-uri-invalid'};
  }
  const checked = checkSigningCertificate(r.document, r.cms, r.certificate);
  if (checked.result !== 'signing-certificate-consistent') return checked;
  const protection = checkAlgorithmProtection(r.document, r.cms, r.algo);
  return protection.result === 'algorithm-protection-consistent' ? {result: 'ready'} : protection;
}

// The client reads the response to its signatures/signHash request (CSC API 2.2.0 section 11.13).
// reply is the HTTP status and the parsed JSON body that came back, or null when no response arrived.
// held.credentialID is the credentialID that the client used for the credentials/info request. The checks run in this order:
//   1. held state and request   steps 1 to 4 above; results pass through.
//   2. credentialID REQUIRED in the request: a nonempty string equal to held.credentialID.
//   3. no response  null gives response-lost.
//   4. status       an integer from 100 to 599. A reply that is no object has no status, so it is refused here.
//   5. refusal      every status other than 200 is refused with its value and its body is not read, also when it holds a
//                   responseID or a valid signature. CSC gives 200 to a successful request (section 10) and gives 202 no
//                   meaning in this method.
//   6. body         acceptResult.
// A lost or refused response does not show that the service did not sign or that the authorization is unspent: the client
// follows the lookup and retry rules of the draft and does not send a new signing request because of it. An equal
// credentialID shows only that the client's own request is consistent. It does not show which key signed; the signature
// check decides that.
export function acceptSignHash(held, signRequest, reply) {
  const r = heldRequest(held, signRequest);
  if (r.result) return r;
  if (!sameCredential(held, signRequest)) return {result: 'request-credential-mismatch'};
  if (reply === null) return {result: 'response-lost'};
  if (typeof reply !== 'object' || !httpStatus(reply.status)) return {result: 'response-status-invalid'};
  if (reply.status !== 200) return {result: 'response-refused', status: reply.status};
  return acceptResult(held, signRequest, reply.body);
}

// The client reads the answer to a signatures/signPolling request (CSC API 2.2.0 section 11.15) for a request it holds.
// poll is the requestID that the client sent, with the HTTP status and the parsed JSON body that came back.
// held.responseID is the responseID of the pending response and signRequest.clientData the value the client sent; both
// are the client's own state and are never taken from the answer. The checks run in this order:
//   1. held state and request   steps 1 to 4 above; results pass through.
//   2. mode         "A", because only an asynchronous request is polled.
//   3. requestID    a value that starts with "sc1:" is the client-ID form of section 4 of the draft and must be a valid
//                   one equal to the held clientData, so a server-generated responseID of that form is not used as an
//                   ordinary ID. Any other value is a nonempty string equal to the held responseID. A poll that is no
//                   object has no requestID and is refused here.
//   4. status       an integer from 100 to 599. 202 means that processing is not complete: the body is not read, a
//                   signature in it is not used, and the client polls again. Every status other than 200 and 202 is
//                   refused with its value and its body is not read.
//   5. body of 200  an object. outcomeState is read first, as in step 5 above, but only the client-ID form defines it, so
//                   with an ordinary ID any outcomeState is invalid; acceptResult does not know the form and allows both values.
//                   Without signatures the result is signatures-missing, also beside a responseID: CSC gives 202 and not
//                   200 for unfinished processing and lists no responseID in this answer. Steps 5 to 9 above read signatures.
// An answer carries no ID that CSC defines, so the client cannot see which request it belongs to. The answer to another
// request over the same document under the same key is accepted, because it is a valid signature over the held document;
// one over another document or by another key fails the verification. A refused poll does not show that the service did
// not sign, and the client does not send a new signing request because of it. Not checked: whether the service declared
// the profile that defines the client-ID form, and the credentialID, because the client polls only for a request whose
// signHash response it has read with acceptSignHash.
export function acceptPoll(held, signRequest, poll) {
  const r = heldRequest(held, signRequest);
  if (r.result) return r;
  if (r.mode !== 'A') return {result: 'poll-request-invalid'};
  const id = poll?.requestID;
  if (typeof id !== 'string' || id.length === 0) return {result: 'poll-request-mismatch'};
  const clientForm = id.startsWith('sc1:');
  if (clientForm ? !validClientId(id) || id !== signRequest.clientData : id !== held.responseID) return {result: 'poll-request-mismatch'};
  const {status} = poll;
  if (!httpStatus(status)) return {result: 'poll-status-invalid'};
  if (status === 202) return {result: 'response-pending'};
  if (status !== 200) return {result: 'poll-refused', status};
  const {body} = poll;
  if (body === null || typeof body !== 'object' || Array.isArray(body)) return {result: 'signatures-missing'};
  if (Object.hasOwn(body, 'outcomeState')) {
    const valid = clientForm && outcomeStates.includes(body.outcomeState) && !Object.hasOwn(body, 'signatures');
    return {result: valid ? 'outcome-state' : 'outcome-state-invalid'};
  }
  if (!Object.hasOwn(body, 'signatures') || body.signatures === null) return {result: 'signatures-missing'};
  return readSignatures(r, body.signatures);
}

// Steps 1 to 4: the held state and the request.
function heldRequest(held, signRequest) {
  const v = checkValidity(held.request, held.response, held.now, held.settings);
  if (v.result !== 'valid') return {result: v.result};
  const set = parameterSets.get(v.algo);
  const document = heldDocument(held);
  if (document === null) return {result: 'document-malformed'};
  if (Object.hasOwn(held, 'cms')) {
    const {result} = checkCmsInput(document, held.cms, v.algo);
    if (result !== 'cms-consistent') return {result};
  }
  const mu = externalMu(v.publicKey, document, Buffer.alloc(0));
  const hashes = signRequest?.hashes;
  if (!Array.isArray(hashes) || hashes.length !== 1 || hashes[0] !== mu.toString('base64')) return {result: 'request-hash-mismatch'};
  if (signRequest.signAlgo !== v.algo || Object.hasOwn(signRequest, 'hashAlgorithmOID') || Object.hasOwn(signRequest, 'signAlgoParams')) return {result: 'request-algorithm-mismatch'};
  const mode = Object.hasOwn(signRequest, 'operationMode') ? signRequest.operationMode : 'S';
  if (mode !== 'A' && mode !== 'S') return {result: 'request-mode-invalid'};
  return {algo: v.algo, publicKey: v.publicKey, set, document, mode, cms: held.cms, certificate: Buffer.from(held.response.cert.certificates[0], 'base64')};
}

// The rest of step 5 for a signatures member that is present and not null, then steps 6 to 9.
function readSignatures({algo, publicKey, set, document, cms, certificate}, list) {
  if (!Array.isArray(list)) return {result: 'signatures-not-array'};
  if (list.length !== 1) return {result: 'signatures-count'};
  const s = list[0];
  if (typeof s !== 'string') return {result: 'signature-not-string'};
  if (!shaped(s, set.signature)) return {result: 'signature-encoding'};
  if (!canonical(s)) return {result: 'signature-encoding'};
  const signature = Buffer.from(s, 'base64');
  if (!verifyPure(set, publicKey, document, signature)) return {result: 'signature-invalid'};
  const checked = checkSigningCertificate(document, cms, certificate);
  if (checked.result !== 'signing-certificate-consistent') return checked;
  const protection = checkAlgorithmProtection(document, cms, algo);
  if (protection.result !== 'algorithm-protection-consistent') return protection;
  return {result: 'accepted', algo, signature};
}

const results = ['accepted', 'request-hash-mismatch', 'outcome-state', 'signatures-missing', 'signatures-not-array',
  'signatures-count', 'signature-not-string', 'signature-encoding', 'signature-invalid'];

// Certificates are named by id from cert-key-cases.json. The signatures were made once with the public RFC 9881 test
// keys of private-key-cases.json, or copied from a named mu-cases.json case; they prove nothing about a real signer.
export function replaySignResultCases(doc, certKeyDoc, muDoc) {
  const resolve = info => {
    const r = structuredClone(info);
    if (r?.cert?.certificates) r.cert.certificates = r.cert.certificates.map(x => certKeyDoc.certificates[x.certificate].der);
    return r;
  };
  const ids = new Set();
  for (const c of doc.cases) {
    assert(!ids.has(c.id) && c.actor === 'client', c.id);
    ids.add(c.id);
    const held = {...c.held, response: resolve(c.held.response)};
    if (c.provenance) {
      // A signature made with another ML-DSA key over the same document bytes verifies under that key.
      const m = muDoc.cases.find(x => x.id === c.provenance.muCase);
      assert(m && m.message === c.held.document && m.signature === c.signResponse.signatures[0], c.id);
      assert(verifyPure(parameterSets.get(m.signAlgo), Buffer.from(muDoc.keys[m.key].publicKey, 'base64'),
        Buffer.from(m.message, 'base64'), Buffer.from(m.signature, 'base64')), c.id);
    }
    if (c.signer) {
      // The certificate whose RFC 9881 test key made the signature, and the context it used.
      const v = certifiedKey(Buffer.from(certKeyDoc.certificates[c.signer.certificate].der, 'base64'));
      assert.equal(v.result, 'certified', c.id);
      assert(verifyPure(parameterSets.get(v.algo), v.publicKey, Buffer.from(c.signer.message, 'base64'),
        Buffer.from(c.signer.signature, 'base64'), Buffer.from(c.signer.context, 'base64')), c.id);
    }
    if (c.arrivedAt !== undefined) {
      // The result arrives after notAfter of the held certificate; the check before submission was inside the period.
      const v = checkValidity(held.request, held.response, held.now);
      assert(v.result === 'valid' && held.now <= v.notAfter && c.arrivedAt > v.notAfter, c.id);
    }
    const latest = c.later ? resolve(c.later) : undefined;
    assert.equal(acceptResult(held, c.signRequest, c.signResponse, latest, c.arrivedAt).result, c.expect, c.id);
  }
  for (const r of results) assert(doc.cases.some(c => c.expect === r), r);
  assert(doc.cases.some(c => !results.includes(c.expect)), 'pass-through');
  return doc.cases.length;
}

const responseResults = ['request-algorithm-mismatch', 'request-mode-invalid', 'outcome-state-invalid', 'response-pending', 'response-id-malformed'];

// Replays signhash-response-cases.json. A case changes the request or the response of a case of signhash-result-cases.json,
// which gives its own result unchanged.
export function replaySignResponseCases(doc, resultDoc, certKeyDoc) {
  const from = id => {const b = resultDoc.cases.find(x => x.id === id); assert(b, id); return b;};
  const ids = new Set();
  for (const c of doc.cases) {
    assert(!ids.has(c.id) && c.actor === 'client', c.id);
    ids.add(c.id);
    const base = from(c.base), response = structuredClone(base.held.response);
    response.cert.certificates = response.cert.certificates.map(x => certKeyDoc.certificates[x.certificate].der);
    const held = {...base.held, response};
    assert.equal(acceptResult(held, base.signRequest, base.signResponse).result, base.expect, c.id);
    const request = {...base.signRequest, ...c.request};
    for (const k of c.requestWithout ?? []) {assert(Object.hasOwn(request, k), c.id); delete request[k];}
    const got = c.signaturesFrom ? {...c.signResponse, signatures: from(c.signaturesFrom).signResponse.signatures} : c.signResponse;
    assert.equal(acceptResult(held, request, got).result, c.expect, c.id);
  }
  for (const r of responseResults) assert(doc.cases.some(c => c.expect === r), r);
  return doc.cases.length;
}

const pollResults = ['poll-request-invalid', 'poll-request-mismatch', 'poll-status-invalid', 'poll-refused', 'response-pending',
  'outcome-state', 'outcome-state-invalid', 'signatures-missing', 'accepted'];

// Replays signpolling-response-cases.json over the held state and requests of signhash-result-cases.json.
export function replayPollCases(doc, resultDoc, certKeyDoc) {
  const from = id => {const b = resultDoc.cases.find(x => x.id === id); assert(b, id); return b;};
  const prepare = c => {
    const base = from(c.base), response = structuredClone(base.held.response);
    response.cert.certificates = response.cert.certificates.map(x => certKeyDoc.certificates[x.certificate].der);
    const held = {...base.held, response};
    assert.equal(acceptResult(held, base.signRequest, base.signResponse).result, base.expect, c.id);
    if (Object.hasOwn(c, 'heldResponseID')) held.responseID = c.heldResponseID;
    const poll = c.signaturesFrom ? {...c.poll, body: {...c.poll.body, signatures: from(c.signaturesFrom).signResponse.signatures}} : c.poll;
    return {held, request: {...base.signRequest, ...c.request}, poll};
  };
  const ids = new Set();
  for (const c of doc.cases) {
    assert(!ids.has(c.id) && c.actor === 'client', c.id);
    ids.add(c.id);
    const {held, request, poll} = prepare(c), got = acceptPoll(held, request, poll);
    assert.equal(got.result, c.expect, c.id);
    assert.equal(got.status, c.status, c.id);
    if (c.asInitialResponse) assert.equal(acceptResult(held, request, poll.body).result, c.asInitialResponse, c.id);
  }
  // Values that JSON cannot write.
  const {held, request, poll} = prepare(doc.cases.find(c => c.expect === 'accepted'));
  // The body of a reply with another status than 200 is not read, not even as a property.
  assert.equal(acceptPoll(held, request, {...poll, status: 202, get body() {throw new Error('body read');}}).result, 'response-pending', 'body of status 202');
  for (const status of [NaN, Infinity, new Number(200), 200n]) {
    assert.equal(acceptPoll(held, request, {...poll, status}).result, 'poll-status-invalid', 'not JSON: status');
  }
  for (const form of [[], () => {}]) {
    assert.equal(acceptPoll(held, request, {...poll, body: Object.assign(form, poll.body)}).result, 'signatures-missing', 'not JSON: body');
  }
  for (const r of pollResults) assert(doc.cases.some(c => c.expect === r), r);
  return doc.cases.length;
}

const replyResults = ['request-credential-mismatch', 'response-lost', 'response-status-invalid', 'response-refused', 'response-pending', 'accepted'];

// Replays signhash-reply-cases.json over the held state and requests of signhash-result-cases.json.
export function replaySignReplyCases(doc, resultDoc, certKeyDoc) {
  const from = id => {const b = resultDoc.cases.find(x => x.id === id); assert(b, id); return b;};
  const prepare = c => {
    const base = from(c.base), response = structuredClone(base.held.response);
    response.cert.certificates = response.cert.certificates.map(x => certKeyDoc.certificates[x.certificate].der);
    const held = {...base.held, response};
    assert.equal(acceptResult(held, base.signRequest, base.signResponse).result, base.expect, c.id);
    if (Object.hasOwn(c, 'heldCredentialID')) held.credentialID = c.heldCredentialID;
    const reply = c.signaturesFrom ? {...c.reply, body: {...c.reply.body, signatures: from(c.signaturesFrom).signResponse.signatures}} : c.reply;
    return {held, request: {...base.signRequest, ...c.request}, reply};
  };
  const ids = new Set();
  for (const c of doc.cases) {
    assert(!ids.has(c.id) && c.actor === 'client' && Object.hasOwn(c, 'reply') !== Object.hasOwn(c, 'poll'), c.id);
    ids.add(c.id);
    const {held, request, reply} = prepare(c);
    const got = Object.hasOwn(c, 'poll') ? acceptPoll(held, request, c.poll) : acceptSignHash(held, request, reply);
    assert.equal(got.result, c.expect, c.id);
    assert.equal(got.status, c.status, c.id);
    if (c.bodyAlone) assert.equal(acceptResult(held, request, reply.body).result, c.bodyAlone, c.id);
  }
  // Values that JSON cannot write.
  const {held, request, reply} = prepare(doc.cases.find(c => c.expect === 'accepted'));
  assert.equal(acceptSignHash(held, request).result, 'response-status-invalid', 'not JSON: reply');
  assert.equal(acceptPoll(held, {...request, operationMode: 'A'}).result, 'poll-request-mismatch', 'not JSON: poll');
  for (const status of [NaN, Infinity, new Number(200), 200n]) {
    assert.equal(acceptSignHash(held, request, {...reply, status}).result, 'response-status-invalid', 'not JSON: status');
  }
  assert.equal(acceptSignHash({...held, credentialID: request.credentialID}, {...request, credentialID: new String(request.credentialID)}, reply).result,
    'request-credential-mismatch', 'not JSON: credentialID');
  for (const r of replyResults) assert(doc.cases.some(c => c.expect === r), r);
  return doc.cases.length;
}

// Replays signhash-member-cases.json. The body of a refused reply, and a responseID beside signatures, throw when they are read.
export function replaySignMemberCases(doc, resultDoc, certKeyDoc) {
  const from = id => {const b = resultDoc.cases.find(x => x.id === id); assert(b, id); return b;};
  const closed = (o, k) => Object.defineProperty(o, k, {enumerable: true, get() {throw new Error('member read: ' + k);}});
  const ids = new Set();
  for (const c of doc.cases) {
    assert(!ids.has(c.id) && c.actor === 'client', c.id);
    ids.add(c.id);
    const base = from(c.base), response = structuredClone(base.held.response), request = {...base.signRequest, ...c.request};
    response.cert.certificates = response.cert.certificates.map(x => certKeyDoc.certificates[x.certificate].der);
    const held = {...base.held, response, credentialID: c.request.credentialID};
    for (const k of c.requestWithout ?? []) {assert(Object.hasOwn(request, k), c.id); delete request[k];}
    const [signature] = from(c.signaturesFrom).signResponse.signatures, reply = structuredClone(c.reply);
    reply.body.signatures = [c.replace ? signature.replaceAll(...c.replace) : signature];
    if (c.replace) assert(reply.body.signatures[0] !== signature && reply.body.signatures[0].replaceAll(c.replace[1], c.replace[0]) === signature, c.id);
    if (Object.hasOwn(reply.body, 'responseID')) closed(reply.body, 'responseID');
    if (reply.status !== 200) closed(reply, 'body');
    const got = acceptSignHash(held, request, reply);
    assert.equal(got.result, c.expect, c.id);
    assert.equal(got.status, c.status, c.id);
  }
  return doc.cases.length;
}

const requestResults = ['ready', 'request-malformed', 'request-hash-mismatch', 'request-algorithm-mismatch', 'request-mode-invalid',
  'request-credential-mismatch', 'client-id-invalid', 'client-data-invalid', 'validity-period-invalid', 'response-uri-invalid'];
const beforeSubmissionOnly = ['request-malformed', 'client-id-invalid', 'client-data-invalid', 'validity-period-invalid', 'response-uri-invalid'];

// Replays sign-request-cases.json over the held state and requests of signhash-result-cases.json.
export function replaySignRequestCases(doc, resultDoc, certKeyDoc) {
  const from = id => {const b = resultDoc.cases.find(x => x.id === id); assert(b, id); return b;};
  const certificateKey = id => certifiedKey(Buffer.from(certKeyDoc.certificates[id].der, 'base64')).publicKey;
  const ids = new Set();
  for (const c of doc.cases) {
    assert(!ids.has(c.id) && c.actor === 'client' && Object.hasOwn(c, 'request') !== Object.hasOwn(c, 'wholeRequest'), c.id);
    ids.add(c.id);
    const base = from(c.base), response = structuredClone(base.held.response);
    response.cert.certificates = response.cert.certificates.map(x => certKeyDoc.certificates[x.certificate].der);
    const held = {...base.held, response, ...c.held};
    const request = Object.hasOwn(c, 'wholeRequest') ? c.wholeRequest : {...base.signRequest, ...c.request};
    for (const k of c.requestWithout ?? []) {assert(Object.hasOwn(request, k), c.id); delete request[k];}
    if (c.hashOf) {
      // The wrong hash is what the case says it is.
      const document = Buffer.from(held.document, 'base64'), {kind, base: b, certificate, context} = c.hashOf;
      const hash = kind === 'sha512' ? createHash('sha512').update(document).digest('base64') : b ? from(b).signRequest.hashes[0]
        : externalMu(certificateKey(certificate), document, Buffer.from(context, 'base64')).toString('base64');
      assert.equal(request.hashes[0], hash, c.id);
    }
    assert.deepEqual(checkSignRequest(held, request), {result: c.expect}, c.id);
    // The check of the reply gives the same result for the held state and request, and reads the reply when they are right.
    if (!beforeSubmissionOnly.includes(c.expect)) assert.equal(acceptSignHash(held, request, null).result, c.expect === 'ready' ? 'response-lost' : c.expect, c.id);
  }
  assert.equal(checkSignRequest(from(doc.cases[0].base).held, undefined).result, 'request-malformed', 'not JSON: signRequest');
  for (const r of requestResults) assert(doc.cases.some(c => c.expect === r), r);
  return doc.cases.length;
}
