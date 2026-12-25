import {pairsOf} from './oauthrequest.mjs';
import {authentication, pushedUnread} from './pushed.mjs';
import {isObject} from './serviceinfo.mjs';
import {httpStatus} from './signresult.mjs';

// A client that has an access token for a signature and no longer wants to sign can ask the service to revoke it. Until then, or
// until it expires, the token can still sign the document. A refresh token that came in the same reply can give more access tokens, and
// the revocation of the access token leaves it valid (CSC API 2.2.0 sections 8.2.5 and 11.3), so the client revokes each of the two
// with a request of its own. revocation holds method, sentAt, request and reply:
//   method    "oauth2/revoke" (CSC API 2.2.0 section 8.2.5, RFC 7009), with request as name and value pairs, or "auth/revoke"
//             (section 11.3), with request as the JSON body
//   sentAt    when the client sent it, in whole seconds of the trusted clock
//   reply     the HTTP status and the body, or null when no response arrived
// checkRevocationRequest runs before the request is sent. record is that of checkSubmission; it need not pass there, because a token
// that was granted for something else should be revoked too.
//   1. record     an object with exactly one authorization, else record-malformed or record-authorization-invalid. For explicit
//                 authorization-method-unsupported: CSC lets a client revoke an access or refresh token, and no SAD.
//   2. form       method and sentAt as above, else revocation-malformed.
//   3. token      the token reply has status 200 and a nonempty string access_token or refresh_token, else revocation-token-missing.
//   4. time       not before the token request, else time-unavailable. The same second passes.
//   5. method     auth/revoke is in methods of the info reply, else method-unsupported or service-info-malformed. oauth2/revoke is not
//                 looked up, because CSC section 11.1 allows the service to leave it out.
//   6. request    the form above, else request-malformed. A token; token_type_hint absent, "access_token" or "refresh_token"; clientData
//                 absent or a string; in pairs none of these, client_id or a client authentication parameter twice; else
//                 revocation-request-invalid. The hint is not compared with the token: the server looks further (RFC 7009 section 2.1).
//   7. same token exactly one of the tokens found in step 3, else revocation-token-mismatch. The result does not say which.
// Not checked: the endpoint, client_id and the client authentication, and the Authorization header of auth/revoke. The tokens are only
// compared and never returned, and nothing says that the other token of the reply is still to be revoked.
const form = 'oauth2/revoke', json = 'auth/revoke';
const single = ['token', 'token_type_hint', 'clientData', 'client_id', ...authentication];
const hints = ['access_token', 'refresh_token'];

export const isRevocation = x => isObject(x) && [form, json].includes(x.method) && Number.isSafeInteger(x.sentAt);

export function checkRevocationRequest(record, revocation) {
  if (!isObject(record)) return {result: 'record-malformed'};
  const usesToken = Object.hasOwn(record, 'oauth2code');
  if (Object.hasOwn(record, 'explicit') === usesToken || usesToken && !isObject(record.oauth2code)) return {result: 'record-authorization-invalid'};
  if (!usesToken) return {result: 'authorization-method-unsupported'};
  if (!isRevocation(revocation)) return {result: 'revocation-malformed'};
  const {method, sentAt, request} = revocation, {reply, sentAt: tokenSentAt} = record.oauth2code;
  const body = reply?.status === 200 && isObject(reply.body) ? reply.body : {};
  const granted = n => typeof body[n] === 'string' && body[n] !== '' ? body[n] : null;
  if (granted('access_token') === null && granted('refresh_token') === null) return {result: 'revocation-token-missing'};
  if (!Number.isSafeInteger(tokenSentAt) || tokenSentAt < 0 || sentAt < tokenSentAt) return {result: 'time-unavailable'};
  if (method === json) {
    const info = record.serviceReply;
    if (info?.status !== 200 || !isObject(info.body) || !Array.isArray(info.body.methods) || !info.body.methods.every(x => typeof x === 'string')) return {result: 'service-info-malformed'};
    if (!info.body.methods.includes(json)) return {result: 'method-unsupported'};
  }
  if (method === form ? !pairsOf(request, pushedUnread) : !isObject(request)) return {result: 'request-malformed'};
  if (method === form && single.some(n => request.filter(p => p[0] === n).length > 1)) return {result: 'revocation-request-invalid'};
  // The value of a member, or undefined when it is absent. An absent one is not the same as null.
  const value = n => method === form ? request.find(p => p[0] === n)?.[1] : Object.hasOwn(request, n) ? request[n] ?? null : undefined;
  const token = value('token'), hint = value('token_type_hint'), clientData = value('clientData');
  if (typeof token !== 'string' || hint !== undefined && !hints.includes(hint) || clientData !== undefined && typeof clientData !== 'string') return {result: 'revocation-request-invalid'};
  return {result: token === granted('access_token') || token === granted('refresh_token') ? 'requestable' : 'revocation-token-mismatch'};
}

// The reply to a revocation request. CSC gives a successful one status 204, and RFC 7009, on which it is based, 200; both are
// accepted at both endpoints, and no other. The body is not read. Status 400 is no success, although CSC gives it for a token that
// is not valid any more: it has the same status and code for a request with a fault. After any other result than revoked the token
// is to be taken as still valid at the service (RFC 7009 section 2.2.1 says so for 503). Revoked does not show that no signature was made with it.
export function readRevocationReply(reply) {
  if (reply === null) return {result: 'response-lost'};
  if (!isObject(reply) || !httpStatus(reply.status)) return {result: 'response-status-invalid'};
  return [200, 204].includes(reply.status) ? {result: 'revoked'} : {result: 'revocation-refused', status: reply.status};
}
