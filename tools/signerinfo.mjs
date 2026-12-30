import {checkAlgorithmProtection} from './algorithmprotection.mjs';
import {parseCertificate} from './certkey.mjs';
import {checkCmsInput, heldDocument} from './cms.mjs';
import {Malformed, dotted, element, integerContent, name, tlv} from './der.mjs';
import {SKI, kids, subjectKeyIdValue} from './extensions.mjs';
import {parameterSets, verifyPure} from './mu.mjs';
import {checkSigningCertificate} from './signingcert.mjs';
import {checkValidity} from './validity.mjs';

// The SignerInfo (RFC 5652 section 5.3) that the client assembles for its ML-DSA signature (RFC 9882), as standard base64 of its DER encoding, against the
// held state of signresult.mjs with the member cms of cms.mjs. The client calls this before it puts the SignerInfo into a SignedData; of the other checks
// only signeddata.mjs calls it. The rules, in this order:
//   1. validity     checkValidity of the held state.
//   2. input        document-malformed of heldDocument, then checkCmsInput; a held state without cms is refused there.
//   2a. returned signature   the optional third argument comes from the accepted reply, outside the held state. If given, even as undefined, it must be
//                   canonical standard base64 text of at least one octet, or the result is returned-signature-malformed.
//   3. form         SEQUENCE { version INTEGER, sid SEQUENCE { issuer SEQUENCE, serialNumber INTEGER } or a primitive [0], digestAlgorithm,
//                   signedAttrs [0] OPTIONAL, signatureAlgorithm, signature OCTET STRING, unsignedAttrs [1] OPTIONAL }, with nothing after it.
//                   Section 5.3 needs DER for signedAttrs alone; that the lengths of all these elements are DER is a rule of this profile. unsignedAttrs is
//                   not empty and is not read, since it can be BER. The parser reads lengths of at most two octets.
//   4. version      1 with issuer and serial number, 3 with a key identifier.
//   5. identifier   the issuer and serial number of the selected certificate, octet for octet, or the value of its subjectKeyIdentifier extension.
//   6. digest       the digestAlgorithm of cms, without parameters. Without signed attributes a verifier ignores this field, but a signer
//                   has to write SHA-512 there (RFC 9882 section 3.3).
//   7. attributes   there exactly when cms states them, and with the tag SET OF in place of [0] the document that was signed (section 5.4).
//   8. signature algorithm   the one of the selected key, without parameters (RFC 9882 section 3.3).
//   9. signature    verifies over the document with the empty context, or the result is signature-invalid.
//   9a. comparison  if given, the returned signature must have the same octets as the verified signature, or the result is signature-not-the-returned-one.
//   10. signing certificate and 11. algorithm protection   as in signresult.mjs, after the comparison.
// A consistent result has returnedSignature, compared when the argument was given and not-compared when it was left out.
const need = (condition, why) => {if (!condition) throw new Malformed(why);};
const body = (der, node) => der.subarray(node.start, node.end);

export function algorithm(der, node) {
  need(node?.tag === 0x30, 'AlgorithmIdentifier');
  const p = kids(der, node);
  need(p[0]?.tag === 0x06, 'algorithm');
  need(p.length <= 2, 'AlgorithmIdentifier');
  return {identifier: dotted(body(der, p[0])), parameters: p.length === 2};
}

function signer(der, node) {
  if (node?.tag === 0x80) return {keyIdentifier: body(der, node)};
  need(node?.tag === 0x30, 'SignerIdentifier');
  const p = kids(der, node);
  need(p[0]?.tag === 0x30, 'issuer');
  need(p[1]?.tag === 0x02, 'serialNumber');
  integerContent(body(der, p[1]));
  need(p.length <= 2, 'IssuerAndSerialNumber');
  // The Name is compared as octets, so its form is read first, as that of a Name in a certificate is.
  element(der, p[0]);
  name(der, p[0]);
  return {issuer: der.subarray(p[0].off, p[0].end), serialNumber: body(der, p[1])};
}

// The fields of a SignerInfo, or null when it is malformed.
function readSignerInfo(text) {
  if (typeof text !== 'string') return null;
  const der = Buffer.from(text, 'base64');
  if (der.toString('base64') !== text) return null;
  try {
    const top = tlv(der, 0, der.length);
    need(top.next === der.length, 'trailing octets');
    need(top.tag === 0x30, 'SignerInfo');
    const [version, sid, digest, ...rest] = kids(der, top);
    need(version?.tag === 0x02, 'version');
    integerContent(body(der, version));
    const out = {version: body(der, version), sid: signer(der, sid), digest: algorithm(der, digest), attributes: null};
    if (rest[0]?.tag === 0xa0) {
      const node = rest.shift();
      out.attributes = der.subarray(node.off, node.end);
    }
    const [signatureAlgorithm, signature, unsigned, ...more] = rest;
    out.algorithm = algorithm(der, signatureAlgorithm);
    need(signature?.tag === 0x04, 'signature');
    out.signature = body(der, signature);
    if (unsigned) {
      need(unsigned.tag === 0xa1, 'unsignedAttrs');
      need(unsigned.end > unsigned.start, 'empty unsignedAttrs');
    }
    need(more.length === 0, 'SignerInfo');
    return out;
  } catch (e) {
    if (e instanceof Malformed) return null;
    throw e;
  }
}

function namesCertificate(sid, certificate) {
  const {issuer, serialNumber, others} = parseCertificate(certificate);
  if (sid.keyIdentifier) {
    const value = others.find(x => x.id === SKI)?.value;
    if (!value) return false;
    return sid.keyIdentifier.equals(subjectKeyIdValue(value, {start: 0, end: value.length}));
  }
  return sid.issuer.equals(certificate.subarray(issuer.off, issuer.end)) && sid.serialNumber.equals(serialNumber);
}

// The octets of a returned signature, or null for a malformed argument.
export function readReturnedSignature(text) {
  if (typeof text !== 'string' || text.length === 0) return null;
  const signature = Buffer.from(text, 'base64');
  return signature.toString('base64') === text ? signature : null;
}

export function checkSignerInfo(held, signerInfo, ...returned) {
  const validity = checkValidity(held.request, held.response, held.now, held.settings);
  if (validity.result !== 'valid') return {result: validity.result};
  const {algo, publicKey} = validity, {cms} = held, document = heldDocument(held);
  if (document === null) return {result: 'document-malformed'};
  const input = checkCmsInput(document, cms, algo);
  if (input.result !== 'cms-consistent') return input;
  const signature = returned.length ? readReturnedSignature(returned[0]) : null;
  if (returned.length && signature === null) return {result: 'returned-signature-malformed'};
  const info = readSignerInfo(signerInfo), certificate = Buffer.from(held.response.cert.certificates[0], 'base64');
  if (info === null) return {result: 'signer-info-malformed'};
  if (!info.version.equals(Buffer.from([info.sid.keyIdentifier ? 3 : 1]))) return {result: 'signer-version-mismatch'};
  if (!namesCertificate(info.sid, certificate)) return {result: 'signer-identifier-mismatch'};
  if (info.digest.identifier !== cms.digestAlgorithm) return {result: 'signer-digest-mismatch'};
  if (info.digest.parameters) return {result: 'signer-digest-parameters'};
  if (cms.signedAttributes && info.attributes === null) return {result: 'signer-attributes-missing'};
  if (!cms.signedAttributes && info.attributes !== null) return {result: 'signer-attributes-unexpected'};
  if (cms.signedAttributes && !Buffer.concat([Buffer.from([0x31]), info.attributes.subarray(1)]).equals(document)) return {result: 'signer-attributes-mismatch'};
  if (info.algorithm.identifier !== algo) return {result: 'signer-signature-mismatch'};
  if (info.algorithm.parameters) return {result: 'signer-signature-parameters'};
  if (!verifyPure(parameterSets.get(algo), publicKey, document, info.signature)) return {result: 'signature-invalid'};
  if (signature !== null && !info.signature.equals(signature)) return {result: 'signature-not-the-returned-one'};
  const checked = checkSigningCertificate(document, cms, certificate);
  if (checked.result !== 'signing-certificate-consistent') return checked;
  const protection = checkAlgorithmProtection(document, cms, algo);
  if (protection.result !== 'algorithm-protection-consistent') return protection;
  return {result: 'signer-info-consistent', returnedSignature: signature === null ? 'not-compared' : 'compared'};
}
