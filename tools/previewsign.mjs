import {createHash} from 'node:crypto';
import {cborItem} from './cbor.mjs';
import {Malformed} from './der.mjs';
import {parameterSets, verifyPure} from './mu.mjs';
import {isObject} from './serviceinfo.mjs';

// What a Relying Party does with the signing key of the WebAuthn sign extension, version 6 (previewSign5), for ML-DSA: it reads the public key at the
// registration and keeps it, and it checks a returned signature against what it kept. Neither check shows where the key or the signature comes from:
// the attestation statement is not verified, and neither is its trust; the signature of the parent assertion and the challenge are not checked.
//
// readSigningKey(expected, generated): expected is {rpId, algorithms}, as the Relying Party asked; generated is {attestationObject, algorithm}, the
// att-obj of the unsigned extension output in canonical base64, with the keys 1, 2 and 3, and, when the caller has it, the algorithm of the output.
// The rules, in this order:
//   1. input        the members have these forms.
//   2. limit        at most LIMIT octets.
//   3. object       one CBOR map of exactly 1 (a text), 2 (octets) and 3 (a map or an array), and nothing after it.
//   4. data         at least 55 octets, a credential ID of at most 1023 that ends within them and, with AT and ED, a COSE_Key, extensions, nothing more.
//   5. RP ID        rpIdHash is the SHA-256 of the RP ID.
//   6. flags        AT and ED are set.
//   7. counter      signCount is 0.
//   8. signing flags  the extensions are exactly previewSign5 with the flags member alone, one of the four values of the version.
//   9. algorithm    the COSE_Key has an integer alg; it is one of ML-DSA-44, -65 and -87 (RFC 9964).
//   10. key         kty AKP, alg and pub and no other member (RFC 9964 section 3; WebAuthn allows no optional member here), pub of the length of the set.
//   11. requested   alg is in the algorithms of the request, and equals generated.algorithm when that is given.
export const ML_DSA = new Map([[-48, '2.16.840.1.101.3.4.3.17'], [-49, '2.16.840.1.101.3.4.3.18'], [-50, '2.16.840.1.101.3.4.3.19']]);
const LIMIT = 65536, SIGNING_FLAGS = [0, 1, 4, 5], AT = 0x40, ED = 0x80;
const need = (condition, why) => {if (!condition) throw new Malformed(why);};
const base64 = s => typeof s === 'string' && Buffer.from(s, 'base64').toString('base64') === s;
const text = s => typeof s === 'string' && s.length > 0;
const exactly = (map, keys) => map instanceof Map && map.size === keys.length && keys.every(k => map.has(k));
const set = algorithm => parameterSets.get(ML_DSA.get(algorithm));

function guarded(read) {
  try {
    return read();
  } catch (e) {
    if (e instanceof Malformed) return null;
    throw e;
  }
}

// WebAuthn section 8.1: a format identifier has at most 32 octets of visible US-ASCII without the quotation mark and the backslash. That it is not empty is
// a rule of this profile.
const FORMAT = /^[\x21\x23-\x5b\x5d-\x7e]{1,32}$/;
const attestationObject = octets => guarded(() => {
  const {value, next} = cborItem(octets, 0);
  need(next === octets.length && exactly(value, [1, 2, 3]), 'attestation object');
  need(typeof value.get(1) === 'string' && FORMAT.test(value.get(1)) && Buffer.isBuffer(value.get(2)) && (value.get(3) instanceof Map || Array.isArray(value.get(3))), 'members');
  return value.get(2);
});

// WebAuthn authenticator data: rpIdHash (32), flags (1), signCount (4), aaguid (16), the length of the credential ID (2), the ID, the COSE_Key and the
// extensions.
const authenticatorData = data => guarded(() => {
  need(data.length >= 55, 'short');
  const flags = data[32], length = data.readUInt16BE(53);
  need(length <= 1023 && 55 + length <= data.length, 'credential ID');
  const out = {rpIdHash: data.subarray(0, 32), flags, signCount: data.readUInt32BE(33), keyHandle: data.subarray(55, 55 + length)};
  if (!(flags & AT) || !(flags & ED)) return out;
  const key = cborItem(data, 55 + length), extensions = cborItem(data, key.next);
  need(extensions.next === data.length && key.value instanceof Map && extensions.value instanceof Map, 'key and extensions');
  return {...out, key: key.value, extensions: extensions.value};
});

export function readSigningKey(expected, generated) {
  const input = isObject(expected) && isObject(generated) && text(expected.rpId) && Array.isArray(expected.algorithms) && expected.algorithms.length > 0 &&
    expected.algorithms.every(Number.isSafeInteger) && base64(generated.attestationObject) && (generated.algorithm === undefined || Number.isSafeInteger(generated.algorithm));
  if (!input) return {result: 'signing-key-input-invalid'};
  const octets = Buffer.from(generated.attestationObject, 'base64');
  if (octets.length > LIMIT) return {result: 'attestation-object-over-limit'};
  const authData = attestationObject(octets);
  if (authData === null) return {result: 'attestation-object-malformed'};
  const data = authenticatorData(authData);
  if (data === null) return {result: 'authenticator-data-malformed'};
  if (!data.rpIdHash.equals(createHash('sha256').update(expected.rpId).digest())) return {result: 'rp-id-mismatch'};
  if (!(data.flags & AT) || !(data.flags & ED)) return {result: 'authenticator-data-flags-missing'};
  if (data.signCount !== 0) return {result: 'sign-count-not-zero'};
  const signing = data.extensions.get('previewSign5');
  if (!exactly(data.extensions, ['previewSign5']) || !exactly(signing, [4]) || !SIGNING_FLAGS.includes(signing.get(4))) return {result: 'signing-flags-invalid'};
  const algorithm = data.key.get(3);
  if (!Number.isSafeInteger(algorithm)) return {result: 'signing-key-malformed'};
  if (!ML_DSA.has(algorithm)) return {result: 'signing-algorithm-unsupported'};
  const publicKey = data.key.get(-1);
  if (!exactly(data.key, [1, 3, -1]) || data.key.get(1) !== 7 || !Buffer.isBuffer(publicKey) || publicKey.length !== set(algorithm).publicKey) return {result: 'signing-key-malformed'};
  if (!expected.algorithms.includes(algorithm)) return {result: 'signing-algorithm-not-requested'};
  if (generated.algorithm !== undefined && generated.algorithm !== algorithm) return {result: 'signing-algorithm-mismatch'};
  return {result: 'signing-key-read', keyHandle: data.keyHandle.toString('base64'), algorithm, publicKey: publicKey.toString('base64'), signingFlags: signing.get(4)};
}

// checkSignature(stored, request, signature): stored is the {keyHandle, algorithm, publicKey} that the Relying Party kept at the registration; request is
// the {keyHandle, tbs} that it sent, with additionalArgs if it sent one; signature is the sig of the authenticator data that the parent assertion signs,
// in canonical base64. The key comes from stored alone.
// The rules, in this order:
//   1. stored       an ML-DSA algorithm, a public key of its length and a key handle.
//   2. request      keyHandle and tbs in canonical base64.
//   3. arguments    no additionalArgs: RFC 9964 gives no construction, and version 6 says to omit the member then.
//   4. key handle   that of the request is the stored one.
//   5. length       the signature has the length of the set.
//   6. signature    pure ML-DSA over tbs with the empty context (version 6 signs the data unaltered; RFC 9964 sets the context).
export function checkSignature(stored, request, signature) {
  if (!isObject(stored) || !ML_DSA.has(stored.algorithm) || !base64(stored.keyHandle) || !base64(stored.publicKey) ||
    Buffer.from(stored.publicKey, 'base64').length !== set(stored.algorithm).publicKey) return {result: 'stored-key-invalid'};
  if (!isObject(request) || !base64(request.keyHandle) || !base64(request.tbs)) return {result: 'sign-request-invalid'};
  if (request.additionalArgs !== undefined) return {result: 'additional-arguments-not-allowed'};
  if (request.keyHandle !== stored.keyHandle) return {result: 'key-handle-mismatch'};
  if (!base64(signature) || Buffer.from(signature, 'base64').length !== set(stored.algorithm).signature) return {result: 'signature-malformed'};
  const valid = verifyPure(set(stored.algorithm), Buffer.from(stored.publicKey, 'base64'), Buffer.from(request.tbs, 'base64'), Buffer.from(signature, 'base64'));
  return {result: valid ? 'signature-valid' : 'signature-invalid'};
}
