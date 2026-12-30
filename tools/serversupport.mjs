import assert from 'node:assert/strict';
import {serverFault} from './issuer.mjs';
import {pairsOf, readOAuthRequest} from './oauthrequest.mjs';
import {authorizationParameters, pushedUnread} from './pushed.mjs';
import {isObject} from './serviceinfo.mjs';

// Before the client sends or pushes an oauth2/authorize request with authorization_details, it checks that the info body of the
// service does not say that the authorization server lacks them. Such a server ignores the parameter (RFC 6749 section 3.1), finds
// no scope either and uses the scope "service" (CSC API 2.2.0 section 8.2.2), so the user approves something else.
// parameters is the request, sent directly or pushed, that passed its own check; server is as in issuer.mjs, or undefined.
//   1. form         info is an object, else service-info-malformed; then the rules of the request alone, with their results.
//   2. scope        a request with scope is supported, and nothing else is read.
//   3. supportsRar  with oauth2 or oauth2Issuer it must be true; CSC section 11.1 makes false the default then. In oauth2Servers each
//                   entry has its own, with the same default. When server names exactly one entry, that one counts. Otherwise the
//                   client can have used any entry, so one that is true is enough. A value that is not a Boolean gives
//                   service-info-malformed. When info names no server, or the list is not a nonempty array of objects, nothing is compared.
//   4. hash type    supportedHashTypes, when present, is an array of strings, else service-info-malformed, that has "dtbsr". The
//                   values come from the CSC Data Model, because the API gives none; this profile uses no other type. CSC makes
//                   the member REQUIRED, but this check does not look for an absent one.
// A server or hash type that is missing gives authorization-details-unsupported. A server that is not valid is taken as not given; the
// check of the answer refuses it. Supported says only what the service says of its authorization server. Not read: the metadata of that
// server, with its authorization_details_types_supported (RFC 9396 section 10).
const unsupported = 'authorization-details-unsupported', malformed = 'service-info-malformed';
const rar = o => Object.hasOwn(o, 'supportsRar') ? o.supportsRar : false;
const isBoolean = x => typeof x === 'boolean';

function supportFault(info, server) {
  if (Object.hasOwn(info, 'oauth2') || Object.hasOwn(info, 'oauth2Issuer')) {
    if (!isBoolean(rar(info))) return malformed;
    if (!rar(info)) return unsupported;
  }
  const list = info.oauth2Servers;
  if (Array.isArray(list) && list.length > 0 && list.every(isObject)) {
    const named = server === undefined || serverFault(server) ? [] : list.filter(x => x.issuerIdentifier === server.issuer), counted = named.length === 1 ? named : list;
    if (!counted.every(x => isBoolean(rar(x)))) return malformed;
    if (!counted.some(rar)) return unsupported;
  }
  if (!Object.hasOwn(info, 'supportedHashTypes')) return null;
  const types = info.supportedHashTypes;
  if (!Array.isArray(types) || !types.every(x => typeof x === 'string')) return malformed;
  return types.includes('dtbsr') ? null : unsupported;
}

export function checkServerSupport(info, parameters, server) {
  if (!isObject(info)) return {result: malformed};
  if (!pairsOf(parameters, pushedUnread)) return {result: 'request-malformed'};
  const request = readOAuthRequest(authorizationParameters(parameters));
  if (request.fault) return {result: request.fault};
  return {result: (request.useDetails ? supportFault(info, server) : null) ?? 'supported'};
}

// Replays the exchanges of server-support-cases.json. For a request with scope every member of info throws.
export function replayServerSupportCases(doc) {
  const ids = new Set(doc.cases.map(c => c.id));
  const trap = (o, k) => Object.defineProperty(o, k, {enumerable: true, get() {throw new Error('value read');}});
  for (const c of doc.exchanges) {
    assert(!ids.has(c.id), c.id);
    ids.add(c.id);
    const {info, form, extra = [], server} = structuredClone(c), parameters = [...structuredClone(doc.parameters[form]), ...extra];
    if (form === 'scope' && isObject(info)) for (const k of Object.keys(info)) trap(info, k);
    for (const p of parameters) if (pushedUnread.includes(p[0])) trap(p, 1);
    assert.deepEqual(checkServerSupport(info, parameters, server), {result: c.expect}, c.id);
  }
  return doc.exchanges.length;
}
