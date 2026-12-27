import {signedAttributes} from './cms.mjs';
import {Malformed, dotted} from './der.mjs';
import {kids} from './extensions.mjs';

// The copy of the algorithm identifiers of the SignerInfo in a CMSAlgorithmProtection attribute (RFC 6211), for a client that states with the member cms that
// its document is the signed attributes of a CMS signature. A verifier that supports the attribute MUST fail when the copy differs from the SignerInfo (section
// 3.1). The client knows its digest and its key, so it can find a wrong copy before the key is used. The attribute can be absent. This runs after the check of
// the signing certificate, the last of the other checks, so a result that a caller had without it stays as it was. The rules, in this order:
//   1. repeated               the attribute occurs once (section 2).
//   2. malformed              it has one value, SEQUENCE { digestAlgorithm, signatureAlgorithm [1] IMPLICIT }, each an AlgorithmIdentifier. macAlgorithm is for
//                             AuthenticatedData only.
//   3. digest-mismatch        digestAlgorithm is the one that cms states.
//   4. digest-parameters      it has no parameters, not even NULL: RFC 5754 section 2, RFC 9688 section 2 and RFC 8702 section 3.1 require this of whoever makes
//                             the identifier. RFC 6211 section 3 leaves it to an implementer whether NULL and no parameters compare as equal.
//   5. signature-mismatch     signatureAlgorithm is the one of the selected key.
//   6. signature-parameters   it has no parameters (RFC 9882 section 2).
// RFC 6211 gives the attribute the first identifier below and the IANA registry the second one. Both are read, first all rules for the first and then all for
// the second; each can occur once. The SignerInfo itself is not seen here, so a pass does not show that it has the same identifiers.
const IDENTIFIERS = ['1.2.840.113549.1.9.52', '1.2.840.113549.1.9.16.2.52'];
export const algorithmProtectionResults = new Set(['repeated', 'malformed', 'digest-mismatch', 'digest-parameters', 'signature-mismatch', 'signature-parameters'].map(x => 'algorithm-protection-' + x));
const need = (condition, why) => {if (!condition) throw new Malformed(why);};

function algorithm(der, node, tag) {
  need(node?.tag === tag, 'AlgorithmIdentifier');
  const p = kids(der, node);
  need(p[0]?.tag === 0x06, 'algorithm');
  need(p.length <= 2, 'AlgorithmIdentifier');
  return {identifier: dotted(der.subarray(p[0].start, p[0].end)), parameters: p.length === 2};
}

// The two algorithms in the values of an attribute, or null when they are malformed.
function algorithms(der, values) {
  if (values.length !== 1) return null;
  try {
    need(values[0].tag === 0x30, 'CMSAlgorithmProtection');
    const p = kids(der, values[0]);
    need(p.length <= 2, 'CMSAlgorithmProtection');
    return {digest: algorithm(der, p[0], 0x30), signature: algorithm(der, p[1], 0xa1)};
  } catch (e) {
    if (e instanceof Malformed) return null;
    throw e;
  }
}

// found has the values of each occurrence of the attribute.
function checkCopy(document, found, digestAlgorithm, algo) {
  if (found.length === 0) return {result: 'algorithm-protection-consistent'};
  if (found.length > 1) return {result: 'algorithm-protection-repeated'};
  const copy = algorithms(document, found[0]);
  if (copy === null) return {result: 'algorithm-protection-malformed'};
  if (copy.digest.identifier !== digestAlgorithm) return {result: 'algorithm-protection-digest-mismatch'};
  if (copy.digest.parameters) return {result: 'algorithm-protection-digest-parameters'};
  if (copy.signature.identifier !== algo) return {result: 'algorithm-protection-signature-mismatch'};
  if (copy.signature.parameters) return {result: 'algorithm-protection-signature-parameters'};
  return {result: 'algorithm-protection-consistent'};
}

// document has passed checkCmsInput with cms, or cms is undefined. algo is the ML-DSA identifier of the selected key.
export function checkAlgorithmProtection(document, cms, algo) {
  if (cms?.signedAttributes !== true) return {result: 'algorithm-protection-consistent'};
  const list = signedAttributes(document);
  for (const type of IDENTIFIERS) {
    const checked = checkCopy(document, list.filter(a => a.type === type).map(a => a.values), cms.digestAlgorithm, algo);
    if (checked.result !== 'algorithm-protection-consistent') return checked;
  }
  return {result: 'algorithm-protection-consistent'};
}
