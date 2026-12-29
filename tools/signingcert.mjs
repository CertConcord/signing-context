import {createHash} from 'node:crypto';
import {parseCertificate} from './certkey.mjs';
import {digests, signedAttributes} from './cms.mjs';
import {Malformed, dotted} from './der.mjs';
import {generalNames, kids} from './extensions.mjs';

// The certificate that the signed attributes of a CMS signature name, for a client that states with the member cms that its document is such attributes.
// signing-certificate-v2 and the older signing-certificate (RFC 5035) list certificates by their digests, and the first one MUST be the certificate that
// verifies the signature. The client holds that certificate, so it can find a wrong one before the key is used. Either attribute can be absent. This runs
// after every other check of its caller except algorithmprotection.mjs, so it hides the result of none of them. The rules, first all of them for
// signing-certificate-v2 and then for signing-certificate, since section 2 has the two evaluated independently:
//   1. repeated            the attribute occurs once.
//   2. malformed           it has one value, SEQUENCE { certs SEQUENCE OF at least one identifier, policies SEQUENCE OPTIONAL }. An identifier is
//                          SEQUENCE { hashAlgorithm AlgorithmIdentifier DEFAULT SHA-256, in v2 only, certHash OCTET STRING, issuerSerial OPTIONAL }, where
//                          issuerSerial is SEQUENCE { issuer GeneralNames, serialNumber INTEGER }. DER leaves the default out. Every identifier is read.
//   3. digest-unsupported  v2: the digest is one of the eight in cms.mjs. The older attribute always has SHA-1, and section 2 has v2 used for no SHA-1 digest.
//   4. digest-parameters   v2: the algorithm has no parameters. The RFCs require this of whoever makes the identifier: RFC 5754 section 2 for SHA-2,
//                          RFC 9688 section 2 for SHA-3 and RFC 8702 section 3.1 for SHAKE. A verifier has to accept NULL for SHA-2.
//   5. mismatch            certHash is the digest of the whole DER certificate (section 5.4.1.1 with erratum 2364).
//   6. issuer-mismatch     issuerSerial, when present, has one name, a directoryName with the issuer of the certificate, and its serial number. That the
//                          octets of the two names are equal is a rule of this profile.
// Rules 3 to 6 are for the first identifier. Another one can limit the certificates that a verifier may use; signingcertchain.mjs compares those with the chain, and
// this check does not. The content of policies is not checked.
const SIGNING_CERTIFICATE_V2 = '1.2.840.113549.1.9.16.2.47', SIGNING_CERTIFICATE = '1.2.840.113549.1.9.16.2.12', SHA_256 = '2.16.840.1.101.3.4.2.1', SHA_1 = {name: 'sha1'};
export const signingCertificateResults = new Set(['repeated', 'malformed', 'digest-unsupported', 'digest-parameters', 'mismatch', 'issuer-mismatch'].map(x => 'signing-certificate-' + x));
const need = (condition, why) => {if (!condition) throw new Malformed(why);};
const body = (der, node) => der.subarray(node.start, node.end);
const sequence = (der, node) => {
  need(node?.tag === 0x30, 'SEQUENCE');
  return kids(der, node);
};

function identifier(der, node, v2) {
  const p = sequence(der, node), k = v2 && p[0]?.tag !== 0x04 ? 1 : 0;
  let algorithm = SHA_256, parameters = false;
  if (k === 1) {
    const a = sequence(der, p[0]);
    need(a[0]?.tag === 0x06 && a.length <= 2, 'AlgorithmIdentifier');
    algorithm = dotted(body(der, a[0]));
    parameters = a.length === 2;
    need(algorithm !== SHA_256 || parameters, 'default hashAlgorithm');
  }
  need(p[k]?.tag === 0x04, 'certHash');
  need(p.length <= k + 2, 'ESSCertID');
  const hash = body(der, p[k]);
  if (p.length === k + 1) return {algorithm, parameters, hash, names: null};
  const q = sequence(der, p[k + 1]), names = sequence(der, q[0]);
  generalNames(der, q[0]);
  need(q[1]?.tag === 0x02, 'serialNumber');
  need(q.length <= 2, 'IssuerSerial');
  return {algorithm, parameters, hash, names, serial: body(der, q[1])};
}

// The identifiers in the values of an attribute, or null when they are malformed.
function identifiers(der, values, v2) {
  if (values.length !== 1) return null;
  try {
    const p = sequence(der, values[0]), certs = sequence(der, p[0]);
    need(p.length <= 2, 'SigningCertificate');
    if (p.length === 2) sequence(der, p[1]);
    need(certs.length >= 1, 'certs');
    return certs.map(x => identifier(der, x, v2));
  } catch (e) {
    if (e instanceof Malformed) return null;
    throw e;
  }
}

// issuer is the DER of the name and serialNumber the content of the INTEGER.
export function sameIssuerAndSerial(document, {names, serial}, {issuer, serialNumber}) {
  return names.length === 1 && names[0].tag === 0xa4 && body(document, names[0]).equals(issuer) && serial.equals(serialNumber);
}

function issuerAndSerial(certificate) {
  const {issuer, serialNumber} = parseCertificate(certificate);
  return {issuer: certificate.subarray(issuer.off, issuer.end), serialNumber};
}

// found has the values of each occurrence of the attribute.
function checkAttribute(document, found, v2, certificate) {
  if (found.length === 0) return {result: 'signing-certificate-consistent'};
  if (found.length > 1) return {result: 'signing-certificate-repeated'};
  const all = identifiers(document, found[0], v2);
  if (all === null) return {result: 'signing-certificate-malformed'};
  const [first] = all, digest = v2 ? digests.get(first.algorithm) : SHA_1;
  if (!digest) return {result: 'signing-certificate-digest-unsupported'};
  if (first.parameters) return {result: 'signing-certificate-digest-parameters'};
  if (!first.hash.equals(createHash(digest.name, digest.options).update(certificate).digest())) return {result: 'signing-certificate-mismatch'};
  if (first.names !== null && !sameIssuerAndSerial(document, first, issuerAndSerial(certificate))) return {result: 'signing-certificate-issuer-mismatch'};
  return {result: 'signing-certificate-consistent'};
}

const valuesOf = (document, v2) => signedAttributes(document).filter(a => a.type === (v2 ? SIGNING_CERTIFICATE_V2 : SIGNING_CERTIFICATE)).map(a => a.values);

// The identifiers of one of the two attributes, each with its digest, which is undefined for an algorithm that is not in cms.mjs, or null without the attribute. document has
// passed checkSigningCertificate with signed attributes. The digest is a copy, so a caller that changes it does not change a later call.
export function listedCertificates(document, v2) {
  const [values] = valuesOf(document, v2);
  return values ? identifiers(document, values, v2).map(x => ({...x, digest: structuredClone(v2 ? digests.get(x.algorithm) : SHA_1)})) : null;
}

// document has passed checkCmsInput with cms, or cms is undefined. certificate is the DER of the selected certificate.
export function checkSigningCertificate(document, cms, certificate) {
  if (cms?.signedAttributes !== true) return {result: 'signing-certificate-consistent'};
  const newer = checkAttribute(document, valuesOf(document, true), true, certificate);
  return newer.result === 'signing-certificate-consistent' ? checkAttribute(document, valuesOf(document, false), false, certificate) : newer;
}
