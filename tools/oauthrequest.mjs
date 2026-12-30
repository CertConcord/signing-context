import assert from 'node:assert/strict';
import {approvalTypes} from './replay.mjs';
import {isObject} from './serviceinfo.mjs';

// When auth/mode of the credential is "oauth2code", the client checks its oauth2/authorize request (CSC API 2.2.0 section
// 8.2.2) before it sends the user there. response is the credentials/info body, signRequest the signing request that passed
// checkSignRequest, parameters the name and value pairs of the query after decoding, as an array in their order: an object
// would hide a name that occurs twice. The checks run in this order:
//   1. form         the first two are objects, parameters is an array of pairs, and every name and every value that may be
//                   read is a string.
//   2. mode         auth/mode is "explicit" or "oauth2code", else auth-mode-invalid; "explicit" uses credentials/authorize
//                   and gives authorization-method-unsupported.
//   3. request      no name occurs twice. response_type is "code" and client_id is not empty. code_challenge_method is
//                   "S256": CSC permits plain and recommends S256; RFC 7636 section 4.2 requires S256 of every client that can use
//                   it, and this profile of every client. code_challenge is then the base64url of 32 bytes, 43 characters
//                   without padding. state, when present, is not empty. request_uri, which only refers to a pushed request,
//                   is refused, and so are the names of the secrets below, which belong to the token request or reply, and request:
//                   a server that supports it uses only the parameters inside that Request Object, also when the query has the same
//                   names (RFC 9101 sections 5 and 6.3), so the values that are compared here would not count.
//   4. form of use  either scope is exactly "credential", or authorization_details is present and scope and the parameters
//                   that CSC forbids beside it are absent; else authorization-scope-invalid.
//   5. parameters   credentialID is the one of the signing request, numSignatures is "1", and hashes is one canonical
//                   base64url value without padding with the same bytes as the one canonical base64 hash of the signing request.
//   6. details      or authorization_details is a JSON array of objects with a type, no member name occurs twice in an object,
//                   and one entry has a credential type. That entry meets the rules that the service applies in section 4 of
//                   the draft, and its signatureQualifier, when present, is a string (CSC Data Model section 7.5), else
//                   authorization-details-invalid; then credentialID, numSignatures and the one digest are
//                   compared. The hash is base64 here, the same string as in the signing request.
// The values of the secrets, of request and of account_token are never read, and the result has no member but its name. Requestable does not
// say that the user will agree or that the server issues a code or a token.
// Not read: redirect_uri, which the server compares with the registered value, hashAlgorithmOID, the value of signatureQualifier, and
// unknown parameters. Whether an entry of locations names the service is not checked. serversupport.mjs checks whether the server
// supports authorization_details.
const secrets = ['code_verifier', 'client_secret', 'client_assertion', 'access_token', 'refresh_token'];
const refused = [...secrets, 'request'];
export const unread = [...refused, 'account_token'];
const notBesideDetails = ['scope', 'credentialID', 'signatureQualifier', 'numSignatures', 'hashes', 'hashAlgorithmOID', 'description', 'account_token', 'lang', 'clientData'];
const nonempty = s => typeof s === 'string' && s.length > 0;
// The bytes of a nonempty canonical encoding, or null.
function decoded(s, encoding) {
  if (!nonempty(s)) return null;
  const bytes = Buffer.from(s, encoding);
  return bytes.toString(encoding) === s ? bytes : null;
}

// Whether list is an array of name and value pairs of strings. The value of a name in closed is not read.
export const pairsOf = (list, closed) => Array.isArray(list) && list.every(p => Array.isArray(p) && p.length === 2 && typeof p[0] === 'string' && (closed.includes(p[0]) || typeof p[1] === 'string'));

export function checkOAuthAuthorizationRequest(response, signRequest, parameters) {
  if (!isObject(response) || !isObject(signRequest) || !pairsOf(parameters, unread)) return {result: 'request-malformed'};
  const auth = response.auth;
  if (!isObject(auth) || !['explicit', 'oauth2code'].includes(auth.mode)) return {result: 'auth-mode-invalid'};
  if (auth.mode === 'explicit') return {result: 'authorization-method-unsupported'};
  const request = readOAuthRequest(parameters);
  return {result: request.fault ?? requestMismatch(request, signRequest) ?? 'requestable'};
}

// The rules 3, 4 and the first part of 6, which need the request alone. Gives the first one that it breaks as fault, or what the
// request asks for: credentialID as sent, and hash, the bytes of its one hash, or null when the count or the hash is wrong.
export function readOAuthRequest(parameters) {
  const names = parameters.map(p => p[0]), has = n => names.includes(n), value = n => parameters.find(p => p[0] === n)?.[1];
  if (new Set(names).size !== names.length) return {fault: 'oauth-request-invalid'};
  if (refused.some(has) || has('request_uri')) return {fault: 'oauth-request-invalid'};
  if (value('response_type') !== 'code' || !nonempty(value('client_id')) || value('state') === '') return {fault: 'oauth-request-invalid'};
  if (value('code_challenge_method') !== 'S256' || decoded(value('code_challenge'), 'base64url')?.length !== 32) return {fault: 'oauth-request-invalid'};
  const useDetails = has('authorization_details'), state = value('state');
  if (useDetails ? notBesideDetails.some(has) : value('scope') !== 'credential') return {fault: 'authorization-scope-invalid'};
  if (!useDetails) return {useDetails, state, credentialID: value('credentialID'), hash: value('numSignatures') === '1' ? decoded(value('hashes'), 'base64url') : null};
  const entry = credentialEntry(parsedDetails(value('authorization_details')));
  if (!entry || Object.hasOwn(entry, 'signatureQualifier') && typeof entry.signatureQualifier !== 'string') return {fault: 'authorization-details-invalid'};
  return {useDetails, state, credentialID: entry.credentialID, hash: entry.numSignatures === 1 ? entryHash(entry) : null};
}
// The request that was sent, read again by a later check: it must still keep the rules that need no other input, with the same results.
export function readSentRequest(parameters) {
  const request = readOAuthRequest(parameters);
  if (request.fault) return request;
  if (!nonempty(request.credentialID)) return {fault: 'authorization-credential-mismatch'};
  return request.hash ? request : {fault: 'authorization-hash-mismatch'};
}
// The first rule on the credentialID and the one hash that the request and the signing request break, or null.
export function requestMismatch(request, signRequest) {
  if (!nonempty(signRequest.credentialID) || request.credentialID !== signRequest.credentialID) return 'authorization-credential-mismatch';
  const signed = Array.isArray(signRequest.hashes) && signRequest.hashes.length === 1 ? decoded(signRequest.hashes[0], 'base64') : null;
  return signed && request.hash?.equals(signed) ? null : 'authorization-hash-mismatch';
}

// The value of the text, or null when it is not JSON or an object in it repeats a member name.
export function parsedDetails(text) {
  let list;
  try {
    list = JSON.parse(text);
  } catch {
    return null;
  }
  return repeatsName(text, list) ? null : list;
}
// The one entry of a credential type in a parsed authorization_details value, or null when the value or that entry breaks a rule.
export function credentialEntry(list) {
  if (!Array.isArray(list) || !list.every(x => isObject(x) && typeof x.type === 'string')) return null;
  const own = list.filter(x => approvalTypes.includes(x.type));
  if (own.length !== 1) return null;
  const [entry] = own, digests = entry.documentDigests;
  if (Object.hasOwn(entry, 'hashes')) return null;
  if (Object.hasOwn(entry, 'locations') && !(Array.isArray(entry.locations) && entry.locations.every(x => typeof x === 'string'))) return null;
  if (Array.isArray(digests) && !digests.every(d => isObject(d) && (!Object.hasOwn(d, 'hashType') || d.hashType === 'dtbsr') &&
      !Object.hasOwn(d, 'signed_props') && !Object.hasOwn(d, 'circumstantialData'))) return null;
  return entry;
}
// The bytes of the one canonical base64 digest of such an entry, or null.
export function entryHash(entry) {
  const digests = entry.documentDigests;
  return Array.isArray(digests) && digests.length === 1 ? decoded(digests[0].hash, 'base64') : null;
}
// JSON.parse keeps the last of two members with one name. text is valid JSON here, so a string before a colon is a member
// name, and a name was dropped when the text has more of them than the parsed value.
function repeatsName(text, parsed) {
  let names = 0;
  for (const m of text.matchAll(/"[^"\\]*(?:\\.[^"\\]*)*"(\s*:)?/g)) if (m[1]) names++;
  for (const open = [parsed]; open.length > 0;) {
    const o = open.pop();
    if (o === null || typeof o !== 'object') continue;
    if (!Array.isArray(o)) names -= Object.keys(o).length;
    for (const x of Object.values(o)) open.push(x);
  }
  return names !== 0;
}

// Replays details-hash-cases.json.
export function replayDetailsHashCases(doc, resultDoc) {
  const body = resultDoc.cases.find(c => c.id === doc.base).held.response;
  for (const c of doc.cases) assert.deepEqual(checkOAuthAuthorizationRequest({...body, auth: c.auth}, c.signRequest, c.parameters), {result: c.expect}, c.id);
  return doc.cases.length;
}

// Replays oauth-authorization-request-cases.json. resultDoc gives the credentials/info body. A secret that the check reads throws,
// and the whole result is compared, so it holds nothing else.
export function replayOAuthAuthorizationRequestCases(doc, resultDoc) {
  const body = resultDoc.cases.find(c => c.id === doc.base).held.response, ids = new Set();
  const sealed = parameters => {
    const list = structuredClone(parameters);
    for (const p of Array.isArray(list) ? list : []) {
      if (Array.isArray(p) && unread.includes(p[0])) Object.defineProperty(p, 1, {enumerable: true, get() {throw new Error('secret read');}});
    }
    return list;
  };
  for (const c of doc.cases) {
    assert(!ids.has(c.id), c.id);
    ids.add(c.id);
    const response = Object.hasOwn(c, 'response') ? c.response : {...body, ...(Object.hasOwn(c, 'auth') && {auth: c.auth})};
    assert.deepEqual(checkOAuthAuthorizationRequest(response, c.signRequest, sealed(c.parameters)), {result: c.expect}, c.id);
  }
  // Values that JSON cannot write.
  const {auth, signRequest, parameters} = doc.cases[0], check = (r, s, p) => checkOAuthAuthorizationRequest(r, s, p).result;
  assert.equal(check(undefined, signRequest, parameters), 'request-malformed', 'not JSON: response');
  assert.equal(check({auth}, undefined, parameters), 'request-malformed', 'not JSON: signRequest');
  assert.equal(check({auth}, signRequest, undefined), 'request-malformed', 'not JSON: parameters');
  assert.equal(check({auth}, signRequest, [...parameters, ...new Array(1)]), 'request-malformed', 'not JSON: pair');
  assert.equal(check({auth}, signRequest, [...parameters, ['x', undefined]]), 'request-malformed', 'not JSON: value');
  const deep = '['.repeat(20000) + ']'.repeat(20000), pkce = parameters.filter(([n]) => !notBesideDetails.includes(n));
  assert.equal(check({auth}, signRequest, [...pkce, ['authorization_details', deep]]), 'authorization-details-invalid', 'nested details');
  for (const [rule, n] of [['accepted', 13], ['not-checked', 10], ['mode', 5], ['request', 31], ['scope', 16], ['credential', 13], ['hash', 43], ['details', 34], ['form', 17], ['order', 9]]) assert.equal(doc.cases.filter(c => c.rule === rule).length, n, rule);
  return doc.cases.length;
}
