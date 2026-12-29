import {SIGNING_TIME, checkCmsInput, heldDocument, signedAttributes} from './cms.mjs';
import {checkValidity, privateKeyPeriod, signingTime} from './validity.mjs';

// The time in the signing-time attribute, compared with the selected certificate and the clock of the client before it signs. The attribute is signed, so the
// time cannot be changed after the signature. RFC 5652 section 11.3 imposes no requirement on its correctness and leaves its acceptance to the recipient, so
// the results 3 to 8 report and are no refusals. No other check calls this one.
// held has the credentials/info request and response, the settings, the document, cms and now, the trusted current time in whole seconds since 1970. limits has
// ahead and behind, the seconds by which the time may be after and before now. No source gives a number, so there is no default. In this order:
//   1. checkValidity, document-malformed of heldDocument, and checkCmsInput; a result that does not pass goes through unchanged and is a refusal.
//   2. signing-time-limits-invalid   ahead or behind is not an integer from 0 to 2^53-1. The comparison is not made.
//   3. signing-time-absent           there is no such attribute, or cms states a signature without signed attributes.
// Then every fact that holds is listed, in this order, and the result is the first one:
//   4. signing-time-outside-certificate         before notBefore or after notAfter of the certificate; limit names which one.
//   5. signing-time-outside-private-key-period  the same for the times that a privateKeyUsagePeriod states.
//   6. signing-time-ahead                       after now by more than ahead.
//   7. signing-time-behind                      before now by more than behind.
//   8. signing-time-near-clock                  none of these.
// All limits are inclusive. difference is the time in the attribute minus now. With asynchronous operation the service can sign later than now, so no result
// says when the signature is made. The time in a countersignature is not read.
export const signingTimeResults = new Set(['signing-time-limits-invalid', 'signing-time-absent', 'signing-time-outside-certificate', 'signing-time-outside-private-key-period',
  'signing-time-ahead', 'signing-time-behind', 'signing-time-near-clock']);
const isLimit = n => Number.isSafeInteger(n) && n >= 0;

export function checkSigningTime(held, limits) {
  const {request, response, settings, cms, now} = held;
  const valid = checkValidity(request, response, now, settings);
  if (valid.result !== 'valid') return {result: valid.result};
  const document = heldDocument(held);
  if (document === null) return {result: 'document-malformed'};
  const input = checkCmsInput(document, cms, valid.algo);
  if (input.result !== 'cms-consistent') return input;
  if (!isLimit(limits?.ahead) || !isLimit(limits?.behind)) return {result: 'signing-time-limits-invalid'};
  const attribute = cms.signedAttributes && signedAttributes(document).find(a => a.type === SIGNING_TIME);
  if (!attribute) return {result: 'signing-time-absent'};
  const time = signingTime(document, attribute.values[0]), difference = time - now, facts = [];
  const compare = (result, {notBefore, notAfter}) => {
    if (notBefore !== null && time < notBefore) facts.push({result, limit: 'notBefore'});
    if (notAfter !== null && time > notAfter) facts.push({result, limit: 'notAfter'});
  };
  compare('signing-time-outside-certificate', valid);
  compare('signing-time-outside-private-key-period', privateKeyPeriod(Buffer.from(response.cert.certificates[0], 'base64')));
  if (difference > limits.ahead) facts.push({result: 'signing-time-ahead'});
  if (-difference > limits.behind) facts.push({result: 'signing-time-behind'});
  return {result: facts[0]?.result ?? 'signing-time-near-clock', signingTime: time, now, difference, facts};
}
