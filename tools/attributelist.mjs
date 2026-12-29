import {checkCmsInput, heldDocument, signedAttributes} from './cms.mjs';
import {Malformed, dotted} from './der.mjs';
import {kids} from './extensions.mjs';
import {checkValidity} from './validity.mjs';

// What the signed attributes of a CMS signature have besides the ones that a check of this component reads, for a client that shows it before the key is used.
// RFC 8551 section 2.5: an interactive sending agent that includes signed attributes other than those listed there SHOULD display them to the user. held has
// request, response, settings, now, document and cms. No other check calls this one. The results, in this order:
//   1. the results of checkValidity other than valid, then document-malformed of heldDocument, and then the results of checkCmsInput other than cms-consistent.
//   2. attributes-absent            cms states a signature without signed attributes.
//   3. attribute-must-be-unsigned   one or more of mustBeUnsigned are there: the countersignature (RFC 5652 section 11.4, MUST NOT), and those that
//                                   ETSI EN 319 122-1 says shall be unsigned. That says it for CAdES; for other CMS signatures it is a rule of this profile.
//   4. commitment-type-repeated     more than one commitment-type-indication. Table 1 of ETSI EN 319 122-1 allows a baseline signature one; for other
//                                   signatures this is a rule of this profile.
//   5. commitment-type-malformed    it does not have exactly one value of the type CommitmentTypeIndication (ETSI EN 319 122-1 clause 5.2.3).
//   6. attributes-unread            one or more attributes that no other check reads. This is a report and no refusal.
//   7. attributes-all-read          each attribute has a check that reads it. This does not say that the check was made or passed.
// From 3 on the report has: about, the types that the result is about; commitmentType, the identifier in the commitment type if there is exactly one such
// attribute and it can be read, or null, also when one of two can be read;
// and attributes, one entry for each type in the order in which the types first occur. Its readBy names the check: cms-input is checkCmsInput,
// signing-certificate is checkSigningCertificate and algorithm-protection is checkAlgorithmProtection. The value of a signing-time and the identifiers after the
// first in a signing certificate attribute are compared by signingtime.mjs and signingcertchain.mjs only.
const ID_AA = '1.2.840.113549.1.9.16.2.', COMMITMENT_TYPE = ID_AA + '16';
const mustBeUnsigned = new Map([
  ['1.2.840.113549.1.9.6', 'countersignature'],
  [ID_AA + '14', 'signature-time-stamp'],
  ['0.4.0.19122.1.3', 'signature-policy-store'],
  ['0.4.0.19122.1.5', 'ats-hash-index-v3'],
  ['0.4.0.1733.2.4', 'archive-time-stamp-v3'],
  [ID_AA + '21', 'complete-certificate-references'],
  [ID_AA + '22', 'complete-revocation-references'],
  [ID_AA + '23', 'certificate-values'],
  [ID_AA + '24', 'revocation-values'],
  [ID_AA + '25', 'CAdES-C-time-stamp'],
  [ID_AA + '26', 'time-stamped-certs-crls-references'],
  [ID_AA + '44', 'attribute-certificate-references'],
  [ID_AA + '45', 'attribute-revocation-references']
]);
const readers = new Map([
  ['1.2.840.113549.1.9.3', ['content-type', 'cms-input']],
  ['1.2.840.113549.1.9.4', ['message-digest', 'cms-input']],
  ['1.2.840.113549.1.9.5', ['signing-time', 'cms-input']],
  [ID_AA + '12', ['signing-certificate', 'signing-certificate']],
  [ID_AA + '47', ['signing-certificate-v2', 'signing-certificate']],
  ['1.2.840.113549.1.9.52', ['cms-algorithm-protection', 'algorithm-protection']],
  [ID_AA + '52', ['cms-algorithm-protection', 'algorithm-protection']]
]);
const names = new Map([
  [COMMITMENT_TYPE, 'commitment-type-indication'],
  [ID_AA + '15', 'signature-policy-identifier'],
  [ID_AA + '17', 'signer-location'],
  [ID_AA + '20', 'content-time-stamp'],
  [ID_AA + '4', 'content-hints'],
  [ID_AA + '7', 'content-identifier'],
  [ID_AA + '10', 'content-reference'],
  ['0.4.0.19122.1.1', 'signer-attributes-v2'],
  ['0.4.0.1733.2.1', 'mime-type'],
  ['1.2.840.113549.1.9.15', 'smime-capabilities'],
  [ID_AA + '11', 'encryption-key-preference']
]);
export const attributeListResults = new Set(['attributes-absent', 'attribute-must-be-unsigned', 'commitment-type-repeated', 'commitment-type-malformed', 'attributes-unread', 'attributes-all-read']);
const need = (condition, why) => {if (!condition) throw new Malformed(why);};
const members = (der, node, most, why) => {
  need(node.tag === 0x30, why);
  const list = kids(der, node);
  need(list.length >= 1 && list.length <= most, why);
  return list;
};

// CommitmentTypeIndication ::= SEQUENCE { commitmentTypeId OBJECT IDENTIFIER, commitmentTypeQualifier SEQUENCE SIZE (1..MAX) OF SEQUENCE { OBJECT IDENTIFIER,
// ANY OPTIONAL } OPTIONAL }. The qualifiers are read for this form only.
function commitmentType(der, values) {
  if (values.length !== 1) return null;
  try {
    const [type, qualifiers] = members(der, values[0], 2, 'CommitmentTypeIndication');
    need(type.tag === 0x06, 'commitmentTypeId');
    if (qualifiers) for (const x of members(der, qualifiers, Infinity, 'commitmentTypeQualifier')) need(members(der, x, 2, 'CommitmentTypeQualifier')[0].tag === 0x06, 'commitmentQualifierId');
    return dotted(der.subarray(type.start, type.end));
  } catch (e) {
    if (e instanceof Malformed) return null;
    throw e;
  }
}

export function checkAttributeList(held) {
  const {request, response, settings, cms, now} = held;
  const valid = checkValidity(request, response, now, settings);
  if (valid.result !== 'valid') return {result: valid.result};
  const document = heldDocument(held);
  if (document === null) return {result: 'document-malformed'};
  const input = checkCmsInput(document, cms, valid.algo);
  if (input.result !== 'cms-consistent') return input;
  if (!cms.signedAttributes) return {result: 'attributes-absent'};
  const types = new Map();
  for (const {type, values} of signedAttributes(document)) {
    const [name, readBy] = readers.get(type) ?? [mustBeUnsigned.get(type) ?? names.get(type) ?? null, null];
    const entry = types.get(type) ?? {type, name, occurrences: 0, values: [], readBy};
    entry.occurrences++;
    entry.values.push(...values);
    types.set(type, entry);
  }
  const all = [...types.values()], commitment = types.get(COMMITMENT_TYPE), stated = commitment?.occurrences === 1 ? commitmentType(document, commitment.values) : null;
  const report = (result, about) => ({result, about: about.map(x => x.type), commitmentType: stated, attributes: all.map(x => ({...x, values: x.values.length}))});
  const unsigned = all.filter(x => mustBeUnsigned.has(x.type)), unread = all.filter(x => x.readBy === null);
  if (unsigned.length > 0) return report('attribute-must-be-unsigned', unsigned);
  if (commitment?.occurrences > 1) return report('commitment-type-repeated', [commitment]);
  if (commitment && stated === null) return report('commitment-type-malformed', [commitment]);
  return unread.length > 0 ? report('attributes-unread', unread) : report('attributes-all-read', []);
}
