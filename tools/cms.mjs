import {createHash} from 'node:crypto';
import {Malformed, attributes, dotted, tlv} from './der.mjs';
import {kids} from './extensions.mjs';
import {isObject} from './serviceinfo.mjs';
import {signingTime} from './validity.mjs';

// The document bytes of a signature that the client will put into a CMS SignedData with ML-DSA (RFC 9882). The client opts in with the member cms of
// its held state: content is the value of the eContent OCTET STRING in base64, contentType the eContentType, digestAlgorithm the identifier in the
// SignerInfo, each identifier in dotted form, and signedAttributes says whether the SignerInfo has signedAttrs. Other members are not read. Without
// cms nothing here runs, and a document that has the form of signed attributes is not found. The rules, in this order:
//   1. input        the four members have these forms. The digestAlgorithm has no parameters here; RFC 9882 section 3.3 omits them for SHA-512 and SHAKE256.
//   Without signed attributes:
//   2. contentType  id-data, because another content type needs signed attributes (RFC 5652 section 5.3).
//   3. digest       SHA-512 (RFC 9882 section 3.3).
//   4. document     the content itself, without the tag and length of the OCTET STRING (RFC 9882 section 3.2).
//   5. form         the content does not have the form of signed attributes, or the signature would also fit a SignerInfo that has them. This is a rule of
//                   this profile; it follows section 5.2 of draft-ietf-lamps-cms-euf-cma-signeddata-03, which is no RFC and says MAY.
//   With signed attributes:
//   2. digest       one that RFC 9882 table 1 lists for the parameter set. There a verifier MAY refuse another one; that this client does is a rule of
//                   this profile.
//   3. document     the DER encoding of the SignedAttributes with the tag SET OF, not the [0] of the message (RFC 9882 section 3.2, RFC 5652 section 5.4):
//                   nothing after it, each member an Attribute, and both SET OFs in order.
//   4. content-type    present once, with one value, an OBJECT IDENTIFIER equal to contentType (RFC 5652 sections 5.6 and 11.1).
//   5. message-digest  present once, with one value, an OCTET STRING equal to the digest of the content (RFC 5652 sections 5.6 and 11.2).
//   6. signing-time    when present, once, with one value: UTCTime for 1950 through 2049 and GeneralizedTime for other years, both with seconds and Z
//                      (RFC 5652 section 11.3). Second 60 is refused as a rule of this profile. Which time it states is not judged;
//                      signingtime.mjs compares it with the certificate and the clock.
// Other attributes are not read here beyond the form of an Attribute, also when one occurs twice; signingcert.mjs reads those that name the signing certificate,
// and algorithmprotection.mjs those that have a copy of the algorithm identifiers; attributelist.mjs reports the ones that no check reads. The parser reads lengths of at most two octets, so
// attributes whose content has 65536 octets or more are refused as malformed.
const DATA = '1.2.840.113549.1.7.1', CONTENT_TYPE = '1.2.840.113549.1.9.3', MESSAGE_DIGEST = '1.2.840.113549.1.9.4';
export const SIGNING_TIME = '1.2.840.113549.1.9.5';
const SHA_512 = '2.16.840.1.101.3.4.2.3';
const strengths = new Map([['2.16.840.1.101.3.4.3.17', 1], ['2.16.840.1.101.3.4.3.18', 2], ['2.16.840.1.101.3.4.3.19', 3]]);
// The digests of RFC 9882 table 1 with the last of the three parameter sets that lists each. RFC 8702 section 3.1 gives the lengths of the two SHAKEs.
export const digests = new Map([
  ['2.16.840.1.101.3.4.2.1', {name: 'sha256', strength: 1}], ['2.16.840.1.101.3.4.2.2', {name: 'sha384', strength: 2}], [SHA_512, {name: 'sha512', strength: 3}],
  ['2.16.840.1.101.3.4.2.8', {name: 'sha3-256', strength: 1}], ['2.16.840.1.101.3.4.2.9', {name: 'sha3-384', strength: 2}],
  ['2.16.840.1.101.3.4.2.10', {name: 'sha3-512', strength: 3}], ['2.16.840.1.101.3.4.2.11', {name: 'shake128', strength: 1, options: {outputLength: 32}}],
  ['2.16.840.1.101.3.4.2.12', {name: 'shake256', strength: 3, options: {outputLength: 64}}]
]);
const base64 = s => typeof s === 'string' && Buffer.from(s, 'base64').toString('base64') === s;
// The octets of the document that a client holds, or null when it is no string in canonical base64. An empty document is one. Each check that takes a held
// state reads the document with this function, after the check of the validity or of the chain and before the check of the cms input, and gives
// document-malformed for null: a decoder that skips a character would let the check pass for other text than the caller holds.
export const heldDocument = held => base64(held.document) ? Buffer.from(held.document, 'base64') : null;
const identifier = s => typeof s === 'string' && /^[0-2](\.(0|[1-9]\d*))+$/.test(s);
const body = (der, node) => der.subarray(node.start, node.end);

// The type of each attribute with the nodes of its values, or null when the document is not the DER encoding of SignedAttributes.
export function signedAttributes(document) {
  try {
    const set = tlv(document, 0, document.length);
    if (set.tag !== 0x31 || set.next !== document.length) return null;
    attributes(document, set);
    return kids(document, set).map(a => {
      const [type, values] = kids(document, a);
      return {type: dotted(body(document, type)), values: kids(document, values)};
    });
  } catch (e) {
    if (e instanceof Malformed) return null;
    throw e;
  }
}

// Whether a content has the form of SignedAttributes: one SET with nothing after it and at least one member, and each member a SEQUENCE of exactly an
// OBJECT IDENTIFIER and a SET. Lengths are definite and minimal and have up to four octets. Nothing inside an identifier or a value is read, and the order
// is not judged. signedAttributes above judges attributes that the client signs; each of its refusals would let a content pass here.
function hasAttributeForm(content) {
  const at = (off, end) => tlv(content, off, end, 4);
  try {
    const set = at(0, content.length);
    if (set.tag !== 0x31 || set.next !== content.length || set.start === set.end) return false;
    for (let off = set.start; off < set.end;) {
      const member = at(off, set.end);
      if (member.tag !== 0x30) return false;
      const type = at(member.start, member.end), values = at(type.next, member.end);
      if (type.tag !== 0x06 || values.tag !== 0x31 || values.next !== member.end) return false;
      off = member.next;
    }
    return true;
  } catch (e) {
    if (e instanceof Malformed) return false;
    throw e;
  }
}

// algo is the ML-DSA identifier of the selected key.
export function checkCmsInput(document, cms, algo) {
  if (!isObject(cms) || !base64(cms.content) || !identifier(cms.contentType) || !identifier(cms.digestAlgorithm) || typeof cms.signedAttributes !== 'boolean') return {result: 'cms-input-invalid'};
  const content = Buffer.from(cms.content, 'base64'), {contentType, digestAlgorithm} = cms;
  if (!cms.signedAttributes) {
    if (contentType !== DATA) return {result: 'signed-attributes-required'};
    if (digestAlgorithm !== SHA_512) return {result: 'cms-digest-not-sha-512'};
    if (!document.equals(content)) return {result: 'cms-content-mismatch'};
    if (hasAttributeForm(content)) return {result: 'cms-content-signed-attributes'};
    return {result: 'cms-consistent'};
  }
  const digest = digests.get(digestAlgorithm);
  if (!digest || digest.strength < strengths.get(algo)) return {result: 'cms-digest-unsuitable'};
  const list = signedAttributes(document);
  if (list === null) return {result: 'signed-attributes-malformed'};
  const [types, messageDigests, times] = [CONTENT_TYPE, MESSAGE_DIGEST, SIGNING_TIME].map(t => list.filter(a => a.type === t).map(a => a.values));
  if (types.length === 0) return {result: 'content-type-missing'};
  if (types.length > 1) return {result: 'content-type-repeated'};
  if (types[0].length !== 1 || types[0][0].tag !== 0x06) return {result: 'content-type-malformed'};
  if (dotted(body(document, types[0][0])) !== contentType) return {result: 'content-type-mismatch'};
  if (messageDigests.length === 0) return {result: 'message-digest-missing'};
  if (messageDigests.length > 1) return {result: 'message-digest-repeated'};
  if (messageDigests[0].length !== 1 || messageDigests[0][0].tag !== 0x04) return {result: 'message-digest-malformed'};
  if (!body(document, messageDigests[0][0]).equals(createHash(digest.name, digest.options).update(content).digest())) return {result: 'message-digest-mismatch'};
  if (times.length > 1) return {result: 'signing-time-repeated'};
  if (times.length === 1 && (times[0].length !== 1 || signingTime(document, times[0][0]) === null)) return {result: 'signing-time-malformed'};
  return {result: 'cms-consistent'};
}
