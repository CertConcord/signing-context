import {isObject} from './serviceinfo.mjs';

// The authorization server to which the client sent its oauth2/authorize request, for the check of the iss parameter in the answer
// (RFC 9207). A client that does not support RFC 9207 gives none, and iss is then ignored. server holds:
//   issuer        the issuer identifier of that server: an https URL without query and fragment (RFC 9207 section 2), in which
//                 two hexadecimal digits follow every percent sign and no character stands that RFC 3986 allows nowhere (section 2).
//   issSupported  a Boolean: whether that server is known to send iss, as authorization_response_iss_parameter_supported of its
//                 metadata (RFC 8414) or a static configuration says.
// The client answers for both values. No metadata is fetched or checked here.
export function serverFault(server) {
  if (server === undefined) return null;
  const valid = isObject(server) && typeof server.issuer === 'string' && /^https:\/\/(?![/?#\\])[!-~]+$/i.test(server.issuer) &&
    !/[?#"<>\\^`{|}]|%(?![0-9a-f]{2})/i.test(server.issuer) && URL.canParse(server.issuer) && typeof server.issSupported === 'boolean';
  return valid ? null : 'authorization-server-invalid';
}

// The first rule on iss that the answer breaks, or null. count is how often iss occurs and iss its value. The strings are compared
// as they are, without URL normalization (RFC 9207 section 2.4). An equal iss passes also when issSupported is false: that section says that
// the client SHOULD discard such an answer, but leaves it to local policy, and an equal value names the expected server.
export function issuerFault(server, count, iss) {
  if (server === undefined || count === 0 && !server.issSupported) return null;
  return count === 1 && iss === server.issuer ? null : 'authorization-issuer-mismatch';
}

// The server against the info body of the service (CSC API 2.2.0 section 11.1), when both are there and the body is conclusive.
// oauth2Issuer must be the same string. An entry of oauth2Servers can have a baseUri in place of an issuerIdentifier, and the client
// can have used that one, so the list is compared only when every entry has an issuerIdentifier; then one must be the same string.
export function infoFault(info, server) {
  const fault = serverFault(server);
  if (fault || server === undefined) return fault;
  if (Object.hasOwn(info, 'oauth2Issuer') && info.oauth2Issuer !== server.issuer) return 'authorization-issuer-mismatch';
  const list = info.oauth2Servers;
  const conclusive = Array.isArray(list) && list.length > 0 && list.every(x => isObject(x) && Object.hasOwn(x, 'issuerIdentifier'));
  return conclusive && !list.some(x => x.issuerIdentifier === server.issuer) ? 'authorization-issuer-mismatch' : null;
}
