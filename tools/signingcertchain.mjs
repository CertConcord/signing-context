import {createHash} from 'node:crypto';
import {checkChain, issuedAs} from './chain.mjs';
import {checkCmsInput, heldDocument} from './cms.mjs';
import {selectCertificate} from './credinfo.mjs';
import {checkSigningCertificate, listedCertificates, sameIssuerAndSerial} from './signingcert.mjs';

// The certificates that signing-certificate-v2 and signing-certificate list after the first one, compared with the chain that the client holds in "chain"
// mode. The attributes are signed, so the list cannot be changed after the signature. The results that start with issuers- report and do not judge, because three
// sources read the list in different ways:
//   RFC 5035 sections 3 and 5     the later certificates limit those that a verifier uses: attribute certificates for authorizations and public key
//                                 certificates for the path. With an issuer left out, a verifier that applies this cannot use the chain.
//   ETSI EN 319 122-1 5.2.2.1     the list may have some or all certificates of the path, and also the trust anchor.
//   erratum 6566 of RFC 5035      has the status Held for Document Update: every listed certificate must be in the chain. It is no rule here.
// No other check calls this one, and no result says that a signature is invalid. held has the credentials/info request and response, the document and cms.
// The results of checkChain, with chain-not-requested for another mode, document-malformed of heldDocument, and the results of checkCmsInput and checkSigningCertificate come first, in this order. Then each attribute is read alone, by its later
// identifiers:
//   1. signing-certificate-digest-parameters  one has a digest algorithm of cms.mjs with parameters; the rule for whoever makes an identifier.
//   2. issuers-unrestricted   there is none, or each names the selected certificate again.
//   3. issuers-none-named     none names an element above the selected certificate, and one is missing or the array has none. All of them can be attribute
//                             certificates, so it is not shown that the path is limited. This is no pass.
//   4. issuers-undetermined   an element is missing, and an identifier with an unknown digest algorithm can be the one that names it.
//   5. issuers-not-listed     an element is missing although another one above the selected certificate is named.
//   6. issuers-covered-with-others   no element is missing, and an identifier names none or has an unknown digest algorithm.
//   7. issuers-covered        no element is missing, and every identifier names one. It speaks of the array only.
// An element is missing when no identifier names it, except the selected certificate and a self-signed last element, which RFC 5280 section 6.1 does not
// count as part of the path; lastElementListed, in the results 3 to 7, says whether the last one is named. lastElement says whether the issuer of the last
// element is not in the array, which this check cannot report as missing. An identifier names an element by the digest of the whole certificate. When its
// issuerSerial is not that of the element it stands in otherIssuerSerial, which changes no result: ETSI EN 319 122-1 clause 5.2.2.3 calls that member a hint.
// Positions in the array and in the list count from 0, which is the selected certificate and the first identifier. The result of the whole is the one of the
// two attributes that stands first in this order, so what is shown stands before what is not determined:
const order = ['signing-certificate-digest-parameters', 'issuers-not-listed', 'issuers-none-named', 'issuers-undetermined', 'issuers-covered-with-others', 'issuers-covered', 'issuers-unrestricted'];
export const listedIssuerResults = new Set(order);

function readList(document, identifiers, chain) {
  const later = identifiers.map((x, position) => ({...x, position})).slice(1), known = later.filter(x => x.digest), positions = list => list.map(x => x.position);
  const digestParameters = positions(known.filter(x => x.parameters));
  if (digestParameters.length > 0) return {result: 'signing-certificate-digest-parameters', digestParameters};
  // The digests of the array are made once for each algorithm, so a long list costs no more of them.
  const made = new Map();
  const elementOf = ({digest: {name, options}, hash}) => {
    if (!made.has(name)) made.set(name, chain.map(c => createHash(name, options).update(c.der).digest('hex')));
    return made.get(name).indexOf(hash.toString('hex'));
  };
  for (const x of known) x.element = elementOf(x);
  const inChain = known.filter(x => x.element >= 0), named = new Set(inChain.map(x => x.element)), last = chain.length - 1;
  const otherIssuerSerial = positions(inChain.filter(x => x.names !== null && !sameIssuerAndSerial(document, x, chain[x.element])));
  if (inChain.length === later.length && [...named].every(i => i === 0)) return {result: 'issuers-unrestricted', otherIssuerSerial};
  const notListed = [...chain.keys()].filter(i => i > 0 && !named.has(i) && !(i === last && chain[i].selfIssued));
  const notInChain = positions(known.filter(x => x.element < 0)), digestUnknown = positions(later.filter(x => !x.digest));
  const report = {notListed, notInChain, digestUnknown, otherIssuerSerial, lastElementListed: last === 0 || named.has(last)};
  if (![...named].some(i => i > 0) && (notListed.length > 0 || last === 0)) return {result: 'issuers-none-named', ...report};
  if (notListed.length > 0) return {result: digestUnknown.length > 0 ? 'issuers-undetermined' : 'issuers-not-listed', ...report};
  return {result: notInChain.length > 0 || digestUnknown.length > 0 ? 'issuers-covered-with-others' : 'issuers-covered', ...report};
}

export function checkListedIssuers(held) {
  const {request, response, cms, settings} = held;
  const linked = checkChain(request, response, settings);
  if (linked.result !== 'chain-consistent') return {result: linked.result};
  const {algo} = selectCertificate(request, response, settings), document = heldDocument(held);
  if (document === null) return {result: 'document-malformed'};
  const input = checkCmsInput(document, cms, algo);
  if (input.result !== 'cms-consistent') return input;
  const chain = response.cert.certificates.map(s => issuedAs(Buffer.from(s, 'base64')));
  const checked = checkSigningCertificate(document, cms, chain[0].der);
  if (checked.result !== 'signing-certificate-consistent') return checked;
  const read = v2 => {
    const identifiers = cms.signedAttributes ? listedCertificates(document, v2) : null;
    return identifiers && readList(document, identifiers, chain);
  };
  const signingCertificateV2 = read(true), signingCertificate = read(false), results = [signingCertificateV2, signingCertificate].map(x => x?.result);
  // After chain-consistent a self-issued last element is self-signed.
  return {result: order.find(r => results.includes(r)) ?? 'issuers-unrestricted', lastElement: chain.at(-1).selfIssued ? 'self-signed' : 'issuer-not-in-array', signingCertificateV2, signingCertificate};
}
