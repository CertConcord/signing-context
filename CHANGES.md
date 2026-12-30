# Changes

Changes that a consumer of this component can see, newest first.

## Draft 01: the comparison with the returned signature

- The SignerInfo and SignedData checks take an optional third argument from the accepted signing reply. A given argument that is malformed, `undefined` among them, gives `returned-signature-malformed`, after the results of the validity, the held document and the `cms` input. A signature that verifies but has different octets gives `signature-not-the-returned-one`.
- Both consistent results now have `returnedSignature`, with `compared` when the signatures matched and `not-compared` when the argument was left out.
- The new `returned-signature-cases.json` corpus has 47 vectors. It reuses the SignerInfo and SignedData corpora.
- The check now needs Python 3 as well: a second reader, written in this project from the draft and RFC 5652 alone, judges the form of the values of the two container corpora. It covers the form only: 278 values are judged and 96 are outside.
- The draft now says that the form step of the SignerInfo check does not judge the members of the signed attributes, which the later checks of the signing certificate and the algorithm protection read from the signed document, that a member of `signerInfos` which is not a SEQUENCE makes the SignedData malformed, and that the digest algorithm has no parameters each time it is in `digestAlgorithms`. No result changes with these sentences. The draft also states the Name form of the issuer, that parameters are not read, the one-octet tag limit and how the characters of the size limit are counted; no result changes with these either.

## Draft 01: the submission time of the exchanges and the format of the signing key object

- A submission time that is no safe integer of 0 or more now gives `time-unavailable` in the check of the exchanges, before any exchange. Before it gave the result of the exchanges or threw, now it is refused.
- An `att-obj` whose format identifier is not 1 to 32 visible US-ASCII characters without the quotation mark and the backslash now gives `attestation-object-malformed`. Before an object that passed the other checks gave the key, now it is refused.
- The renewal checks do not read the request of the authorization. A client that calls them directly runs the check of the use of that authorization first.
- `renewal-cases.json` has one vector more, a whole record that renews a request for two signatures and is refused at `authorization-request`.
- The new `grant-time-format-cases.json` corpus has 20 vectors. No earlier vector changes its result.

## Draft 01: values outside their rule or grammar

- A default validity period that is a number above the declared maximum now gives `unsupported` also when it is no safe integer. Before it was accepted when the request named its period, now it is refused.
- An issuer identifier with an incomplete percent escape or a character that RFC 3986 allows nowhere now gives `authorization-server-invalid`, as does one whose host starts with a character outside visible ASCII. Before it was accepted, now it is refused. Where `/info` is read for the server with that identifier, such an input counts as no server, so every entry of `oauth2Servers` counts.
- A `code` or `error` of the authorization answer with a character outside its grammar in RFC 6749 now gives `authorization-answer-invalid`. Before it gave `code-received` or `authorization-refused`, now the answer is refused.
- A SignerInfo whose issuer does not have the form of a Name, as that of a certificate is read, now gives `signer-info-malformed`. Before it gave `signer-identifier-mismatch`, or the result of an earlier rule such as `signer-version-mismatch`, now it is read as malformed.
- The status input counts a credential only as an own enumerable member of the map.
- The new `value-grammar-cases.json` corpus has 43 vectors. One earlier vector changes: `issuer-first-octet-of-content` of compared-value-cases.json gave `signer-identifier-mismatch` and now gives `signer-info-malformed`.

## Draft 01: the status input of the amendment and vectors for single rules

- New: a check of the status input as the client receives it, against the ceremony, the other two inputs and the list of allowed credentials.
- The new `guard-cases.json` corpus has 31 vectors: these, and one each for a rule that no earlier vector depended on. No earlier result changes.
- The draft now says that the host fixture with another origin holds the authenticator alone.

## Draft 01: the ML-DSA signing key of the WebAuthn sign extension

- New: a check that reads the signing public key from the `att-obj` of version 6 of the extension, and a check of a returned signature against the kept key, for ML-DSA only. They do not verify the attestation, the parent assertion or the challenge.
- The new `previewsign-cases.json` corpus has 112 vectors. No earlier result changes.
- The draft now says that the 7-SNAPSHOT version of the extension uses the integer of `op` for another input, and that the use of ML-DSA alone differs from a recommendation of ETSI TS 119 312 V2.2.1.

## Draft 01: content that has the form of signed attributes

- Before, the check of the `cms` input accepted, without signed attributes, a content that has the form of signed attributes, and so did every later check that takes it. A verifier can take the same signature for one of a SignerInfo with these attributes. Now the result is `cms-content-signed-attributes`, also for a record of a request that was already sent, at its step `sign-request`. The draft says what stays open in the other direction.
- The new `content-attribute-cases.json` corpus has 30 vectors.
- The draft gives new figures for the time to read a large SignedData.

## Draft 01: the length of a very long signature, and two deadlines

- Before, the authenticator of the two-clock model wrote a wrong CBOR length for a signature of 65536 octets or more. Now the length is right. The browser still cannot read such an answer, so no result changes.
- The draft said that once either clock has reached its deadline the result can no longer be returned. Only the deadline of the browser has this effect. After the one of the authenticator it makes no further answer with the result, and an answer that it made before can still be released, as the paragraph on two clocks already said.

## Draft 01: inputs that the readers accepted or could not read

- Before, a sending time that is no time, between a 202 reply and the result of an authorization, was not seen, and the result was `authorized` or `submittable`. Now it is `time-unavailable`.
- Before, the check of a repeated signing request ended with an exception for members nested some thousand levels deep, and a poll reply of another status than 200 whose `body` cannot be read did the same. Now both give a result.
- Before, a SignerInfo serial number that is empty or not minimal gave `signer-identifier-mismatch`, and an algorithm identifier of a private key that is not well formed gave `not-ml-dsa`. Now they are `signer-info-malformed` and `malformed-key`.
- Before, a granted entry or the entry of a token request whose `signatureQualifier` is not a string was accepted. Now the result is `authorization-details-invalid`.
- Before, an entry of `oauth2Servers` other than the named one could give `service-info-malformed`. Now only the `supportsRar` of the entry that counts has to be a Boolean.
- Before, the checks after the authorization request accepted one without its `credentialID`, its `numSignatures` or its one hash, so a pushed reply was `request-pushed` and an answer `code-received`. Now they give `authorization-credential-mismatch` or `authorization-hash-mismatch`.
- In the two-clock model, a signing key call that returns at or after the deadline now gives `op-unknown` also when it gave no signature, so the browser takes the operation as spent.
- The new `reader-point-cases.json` corpus has 31 vectors. No earlier vector changes its result.

## Draft 01: a failed signing call, absent fields and renewals

- Before, the two-clock model kept no record when the signing key call failed, so a repeated request used the key again. It also kept and passed on the buffers of its callers and returned a result that was signed after its deadline. Now the record stands before the call, only a nonempty Buffer is a signature, the values are copies, and the deadline and the time are read again after the call.
- Before, a WebAuthn result was `linked` when the request and the result both lacked the RP ID, origin, challenge, credential ID, key handle or signing input, or had them empty. Now each of these must be a nonempty string, and the result names the comparison that fails.
- A ceremony with an empty operation ID now stays unresolved after a delivery, where it completed before.
- Before, the model of the core service renewed an authorization of `credentials/authorize` that was not for one signature over one digest in canonical base64, had no `credentialID` that is a string, or had members of an approval object, other entries or a refused `signatureQualifier`, accepted a `signatureQualifier` in an approval object that was not a string, and admitted a request with its own period under a default above the maximum. Now these give `renewal-declined` and `unsupported`.
- The RSA exception is closed for a negative state time, also for a direct caller.
- The new `model-point-cases.json` corpus has 36 vectors. No earlier vector changes its result.

## Draft 01: the renewal of an authorization and members of an approval object

- Before, the model of the core service renewed the authorization of every grant: also of `oauth2/authorize`, of a credential creation or deletion, and of a grant that it does not know. Now only an authorization of `credentials/authorize` can be renewed, as CSC API 2.2.0.0 section 11.11 says, and the result for every other one is `renewal-declined`. Its token and its expiry stay as they were.
- Before, the model did not look at `type`, `locations`, `signatureQualifier` or `otherDetails` of an authorization with `hashes`, so it also accepted one whose `locations` name another service. CSC API 2.2.0.0 section 8.2.2 forbids `hashes` beside `authorization_details`. Now `type`, `locations` and `otherDetails` give `unsupported`, before the checks of the revocation, the expiry and the binding. `signatureQualifier` gives it for `credentials/authorize`, which has no such parameter (section 11.8), and for `oauth2/authorize`, which has it, only when it is not a string.
- Before, a WebAuthn result was `linked` when it had the same operation ID as the request, also when that ID was not of 16 to 64 bytes, which the model writes as lowercase hexadecimal digits. Now the result is `operation-mismatch`.
- The new `renewal-and-form-cases.json` corpus has 38 vectors. One vector of `cases.json` has another result now, in `superseded.json`: it renews an authorization of `oauth2/authorize`.
- New: an entry of `superseded.json` can replace only the results of a case. The check refuses one that replaces an input or drops the steps.

## Draft 01: an approval object needs an OAuth authorization

- Before, the model of the core service also accepted an authorization of `credentials/authorize` with an approval object (`documentDigests`) and no `hashes`. CSC API 2.2.0.0 section 11.8 has no parameter for such an object. Now the result is `unsupported`, before the checks of its type, its location and its expiry. An authorization of a credential from `oauth2/authorize` can carry it as before.
- Before, a WebAuthn result with an operation ID in the signed authenticator data was `linked` to a request that had none, and a ceremony took it as `completed` or `reuse-detected`. Now the result is `operation-mismatch`, as for another operation ID, after every other check of the result.
- The draft now says that ceremony evidence needs a registered signing key, and why. The model already required it.
- 23 vectors of `cases.json` have another input: their approval object now belongs to an `oauth2/authorize` authorization, because an approval object now needs one. Their expected results are the same.
- The new `approval-grant-cases.json` corpus has 11 vectors. No other vector changes, neither its input nor its result.

## Draft 01: vectors for single conditions of the models

- The new `input-condition-cases.json` corpus has 97 vectors for the core service, the host mapping, the same-client browser origin and the remote key boundary. They test conditions that the earlier vectors did not test, such as an authorization that was never issued, a key identity that is not a string and an octet outside its range.
- No rule changes, and no earlier vector changes its result.

## Draft 01: how the checks of the chain are called

- Before, the check of the certificate chain, the one of its validity and the one of the listed certificates ended with an error and no result when the `credentials/info` request was not in "chain" mode, also for a client that uses "single" mode or leaves the member out. Now the result is `chain-not-requested`. It comes before every other result of these checks.
- The check of the chain asked up to four times whether the runtime can import the SLH-DSA key of an issuer. When the first import succeeded and a later one failed, it ended with an error and no result, or gave `chain-unsupported` for a self-signed last element. Now it asks at most once for each element, so a later import no longer changes the result. The verification of a signature loads the key by itself, and this change does not cover a failure there.
- The draft now says of one host vector that the answer of the authenticator has the signature. The model has no page.
- The new `chain-call-cases.json` corpus has 67 vectors. No earlier vector changes its result.

## Draft 01: a status request while the authenticator has no time

- Before, a status request to the proposed authenticator had the answer `op-unknown` (9) while the authenticator had no time, as for an operation that it does not hold. Now the answer is `time-unavailable-retry-later` (11) for every operation, whether it is held, spent or unknown.
- The check before the first dispatch in the same-client browser profile is such a request. Before, the browser took that answer as the statement that there is no result and sent the sign request, so it could miss the result of another client, or of its own operation after a reset of its profile. Now it sends nothing after 11, leaves the reservation as it was, and the same request can come again later. An answer 11 to a later status request changes no record of the browser and no result for the page.
- The draft says what stays open: another client can sign between the check and the sign request, and an authenticator that follows the earlier text still answers `op-unknown` without time, which the browser cannot tell from a true answer.
- The new `status-time-cases.json` corpus has 81 vectors. 17 vectors of `two-clock-cases.json` and 28 of `webauthn-time-cases.json` have another result now. They are in `superseded.json`, which for them has all steps of the vector, because their expectations are in the steps.

## Draft 01: a held document that is not canonical base64

- Before, every check that takes a held state except the one of the record before submission also accepted a held document in another form: base64url, with a line break or another character, without padding, as octets or as an array. That includes the checks that accept a returned signature, so the result was `accepted` after the service had signed. A number or an absent document ended these checks with an error and no result. Now the document must be a string in canonical base64, or the result is `document-malformed`. An empty document is still accepted.
- This applies to the check of the signing request, the three checks of a returned signature, and those of the listed certificates, the signing-time, the list of signed attributes, the SignerInfo and the SignedData. The rule comes after the check of the validity or of the chain and before the check of the `cms` input. The record before submission keeps its result `record-malformed`.
- `listedCertificates` gave its caller the object of the module that describes a digest, and `checkChain` gave `settings.importKey` the one that describes a parameter set. A caller that changed it changed later calls. Now each gets a copy.
- The draft now says what the time to read a large SignedData is, and that the content of the parameters of another digest algorithm in it is not read.
- The new `held-document-cases.json` corpus has 145 vectors. No earlier vector changes its result.

## Draft 01: a browser and an authenticator with different clocks

- The proposed same-client browser profile no longer assumes that the browser and the authenticator read the same clock. Each judges by its own: the authenticator when it answers, the browser when it releases the answer.
- Sections 6.1 and 6.1.1 disagreed: after `time-unavailable-retry-later` the caller was told to repeat the request, but the browser had already recorded the dispatch and would never send it again. Now that answer to the call that wrote the mark removes it, and the repeated request has the same challenge, the same input and a new deadline of the browser. No other answer does this.
- An answer that is lost, cannot be read or has another error value than 9, 10 and 11 to the first sign request leaves the operation unresolved; 9 and 10 spend it, also in reply to a sign retry of a completed operation. A retry of an unresolved operation is a status request and never a second sign request.
- An unrepresentable deadline spends the reservation only if the browser finds it. If only the authenticator does, the browser cannot tell that from another error and the operation is unresolved. Before, the draft said that it was spent in both cases. The draft also no longer says that the result is erased when only the deadline of the browser is reached; it can then no longer be returned. When two calls are made for one reservation, their sign requests are never open at the same time, and the browser must not let one call spend an operation that the other has dispatched. The model runs one call at a time and does not show this.
- The draft now says that the check for the result of another client before the first dispatch can miss one while the authenticator has no time, and that the profile rests on the unpredictable challenge. Therefore one sentence is narrower: after a reset of its profile, a browser is kept from reclaiming an old operation as a new one only if this check sees the result; if it does not, that result can be returned until the authenticator reaches its deadline: by the sign request if the input is the same and time returns before it, and by every status request after an answer that left the operation unresolved. An earlier deadline of the browser no longer counts. A result that the check sees now spends the reservation.
- The new `two-clock-cases.json` corpus has 252 vectors. No earlier vector changes its result.

Follow-up to the list of signed attributes:

- The draft now says that the report has no commitment type when there are two such attributes, that a client which follows RFC 8551 section 2.5 should display CMSAlgorithmProtection as well, and that the content of a second member of a commitment qualifier is checked only by the DER rules for all signed attributes.
- The new `attribute-list-order-cases.json` corpus has 2 vectors for the order of the earlier checks and for an attribute that occurs three times. No check changes.

Notices: `NOTICE` now also names the SLH-DSA examples of RFC 9909 in three case files and the NIST test keys in two of them.

## Draft 01: notices for the examples of two RFCs

- `NOTICE` now names every case file with keys, certificates or messages of RFC 9881 and RFC 9882, which are under the Revised BSD License. Before, it left out the RFC 9882 messages in four files and the RFC 9881 material in twenty. No case changes.

## Draft 01: signed attributes that no check reads

- New: before it signs, a client can get a list of the signed attributes, with the check that reads each one, or none. A commitment, a signature policy or an unknown attribute that the application added is then no longer signed unnoticed. RFC 8551 section 2.5 recommends that an interactive client shows such attributes to the user.
- The check refuses thirteen attributes that must be unsigned, with `attribute-must-be-unsigned`: the countersignature (RFC 5652 section 11.4) and twelve of ETSI EN 319 122-1. It refuses a commitment type that occurs twice or cannot be read, with `commitment-type-repeated` and `commitment-type-malformed`.
- The refusals of the validity check and of the `cms` input come first. No other check calls the new one, so a client that does not make it gets the same results as before and still signs such attributes.
- The new `attribute-list-cases.json` corpus has 101 vectors. No earlier vector changes its result.

## Draft 01: the time in a signing-time attribute

- New: before it signs, a client can compare the time in the signing-time attribute with the validity of its certificate, with a privateKeyUsagePeriod and with its clock. The report lists what does not fit and gives the difference to the clock in seconds.
- The caller must give both limits for the clock. There is no default, and an invalid limit gives `signing-time-limits-invalid`.
- Apart from that result and the refusals of the validity check and of the `cms` input, which come first, the check reports and does not refuse. RFC 5652 section 11.3 imposes no requirement on the correctness of this time.
- The new `signing-time-cases.json` corpus has 106 vectors. No other check calls the new one, and no earlier vector changes its result.
- The function `signingTime` that `tools/validity.mjs` exports returned true or false before. It now returns the time in seconds since 1970, or null for a value that does not have the form of RFC 5652 section 11.3. The start of 1970 gives 0, so a caller has to compare with null.

## Draft 01: the issuers that a signing certificate attribute lists

- New: a client in `certificates` "chain" mode can compare the certificates that signing-certificate-v2 or signing-certificate lists after the first one with its own chain before it signs. The report gives the issuers that are not listed, the identifiers that name no element of the chain, and those with an unknown digest algorithm.
- The check reports and does not judge. RFC 5035, its erratum 6566, which is held for a document update, and ETSI EN 319 122-1 read such a list in different ways, and the draft says how. The results whose names start with `issuers-` are no refusals. A later identifier with parameters in a known digest algorithm is refused, with `signing-certificate-digest-parameters`.
- Another issuer and serial number in a later identifier are reported and change no result. For the first identifier they still give `signing-certificate-issuer-mismatch`.
- An object identifier with very long parts is now read in much less time. No result changes; the new `dotted-identifier-cases.json` corpus has 68 vectors for it.
- The new `signing-certificate-chain-cases.json` corpus has 132 vectors. No other check calls the new one, and no earlier vector changes its result.

## Draft 01: the SignedData of a CMS signature

- New: a client that has assembled a SignedData can check it against its held state before it sends it. The version, the digest algorithms, the content type, the content and the certificates are compared, and then the check of the SignerInfo runs. There are eleven new refusals, in the table of the order of the rules, and a pass says whether the content and the selected certificate are in the value.
- The check is for what this client makes: DER, one SignerInfo, and certificates and CRLs in their usual types only. RFC 5652 also allows other forms, and a refusal of one of them does not say that it is wrong.
- That the digest algorithm must be listed is a rule of this profile. An absent content and absent certificates are not refused.
- The largest value has 16777218 octets. This check alone reads lengths of three octets; the other checks keep their limits.
- A result of this check is no reason to sign again: the client assembles the value again from the signature that it has.
- The draft now says that a service should write names as RFC 4514 section 2 does, and that quotation marks and spaces next to a plus sign make a name malformed. That is no change of a result.
- The new `signed-data-cases.json` corpus has 204 vectors and the new `compared-value-cases.json` corpus has 6 for behavior that does not change. No other check calls the new one. It calls the check of the SignerInfo, which until now no other check called. No earlier vector changes its result.

## Draft 01: one list of superseded expectations

- New: `superseded.json` lists the 113 cases of earlier corpora whose expectation a later change replaced, with the earlier expectation, the present one, the section of this file that made the change and a corpus that holds the present result. A member that the present expectation leaves out, such as `selected`, has no value any more.
- The lists `superseded` in six corpora stay as they are and agree with it. In `credential-list-cases.json` 16 more cases of the array `through` take their result from a listed case; they are not listed again.
- No result changes.

## Draft 01: the SignerInfo of a CMS signature

- New: a client that has put its signature into a SignerInfo can check that SignerInfo against its held state before it goes into a SignedData. The version, the signer identifier, the digest algorithm, the signed attributes, the signature algorithm and the signature are compared, and then the checks of the signing certificate and of the algorithms run. There are ten new results, in the table of the order of the rules.
- A SignerInfo in BER is refused, and so are parameters of the digest algorithm and an issuer name with other octets than in the certificate. The first and the last are rules of this profile, and the second is the rule for whoever makes the identifier.
- The content of the unsigned attributes and the rest of the SignedData are not checked.
- A result that names a fault of the SignerInfo is no reason to sign again: the client assembles it again from the signature that it has.
- The new `signer-info-cases.json` corpus has 170 vectors. No other check calls the new one, and no earlier vector changes its result.

## Draft 01: limits for large and nested replies

- The comparison of `cert/issuerDN` and `cert/subjectDN` with the certificate has a limit. When an RDN of more than 16 values has one that cannot be compared or a short name that is not known, and no difference is shown, the new results are `issuer-dn-over-limit` and `subject-dn-over-limit`. Names that are equal have no such limit, and the time to compare them grows in proportion to their values. This is stricter than `not-compared`, which a shorter RDN of this kind still has.
- A serial number, name or listed identifier of more than 393216 characters gives `serial-number-over-limit`, one of the two results above, `qc-statements-over-limit` or `policy-over-limit`. Before, a serial number of hundreds of millions of digits ended the check with an exception.
- `readCredentialList` now returns the members of the entry that the credentialInfo table defines and leaves out the others, so a caller that read another member from it no longer finds it. Before, it copied the whole entry, and an entry with a deeply nested member ended the check with an exception.
- The new `reply-limit-cases.json` corpus has 122 vectors. No earlier vector changes its result.

## Draft 01: the algorithm identifiers in signed attributes

- When the member `cms` states signed attributes, a CMSAlgorithmProtection attribute of RFC 6211 in them must now have the stated digest algorithm and the algorithm of the selected key. Before, it was not read, and one with other algorithms gave `ready`, `accepted` or `submittable`. There are six new results, in the table of the order of the rules.
- An absent attribute is not refused. The identifier in RFC 6211 and the one in the IANA registry differ, and an attribute with either is checked. Two attributes, one with each, are not a repetition.
- Parameters are refused, also NULL for a digest algorithm. The RFCs require this of whoever makes the identifier; RFC 6211 leaves the comparison of NULL with absent parameters to the implementer.
- The new results come after those of the signing certificate and in the same places, so an input that was refused before has the same result. The client must not sign again because of one of them.
- Two vectors of `cms-input-cases.json`, which used this attribute as an example of one that is not read, change from `ready`: `other-twice` gives `algorithm-protection-repeated` and `other-no-value` gives `algorithm-protection-malformed`.
- The new `algorithm-protection-cases.json` corpus has 248 vectors and lists these two under `superseded`.
- The draft now says that a failed check before submission shows nothing about what became of the request, because the replies are then not read.

## Draft 01: the signing certificate in signed attributes

- When the member `cms` states signed attributes, a signing-certificate-v2 or signing-certificate attribute of RFC 5035 in them must now name the selected certificate. Before, neither was read, and attributes that name another certificate gave `ready`, `accepted` or `submittable`. There are six new results, in the table of the order of the rules.
- An attribute that is absent is not refused, and with either one alone the same rules apply. The older attribute has a SHA-1 digest and binds the certificate only as strongly as that.
- That the issuer name must have the same octets as the one in the certificate is a rule of this profile. A digest algorithm with parameters is refused, which the RFCs require of whoever makes the value; for SHA-2 a verifier must accept NULL.
- The new results come last. An input that was refused before has the same result, also in the check before submission, where a later step comes first. When the replies to a submitted request are read, a signature that verifies gives the new result with its exchange, and the client must not sign again because of it.
- Identifiers after the first are checked for their form only, and a pass does not show conformance to CAdES.
- The new `signing-certificate-cases.json` corpus has 222 vectors. No earlier vector changes its result.

## Draft 01: the time of the proposed WebAuthn models

- The models of the proposed authenticator and of the browser origin gate now answer while time is unavailable. Before, both stopped with an error at a reading earlier than the latest one or at a value that is not a safe integer of 0 or more, and the draft did not say what to do then.
- Such a reading now makes time unavailable until a recovery with a reading not earlier than the latest one. The latest reading is kept, also one seen while time is unavailable, and in the browser it is kept across a reload and a reset.
- While time is unavailable no key is invoked and no result is returned or shown to a page. A sign request that nothing else refuses gets `clock-unavailable` in the models and changes no state, and a status lookup of a held result gets `unknown`. That `unknown` does not say that the operation was not executed.
- New: the proposed error value `time-unavailable-retry-later`, 11, for such a sign request, so that a caller can tell it from a spent operation. It is part of the proposed amendment and of no published version.
- A result is erased as soon as a reading has reached its deadline, also while time is unavailable. The draft states the cost: one wrong reading far in the future erases every held result whose deadline it has reached, and after the next correct reading nothing is signed or returned until the clock reaches it.
- The models assume that the browser and the authenticator read the same clock. Two clocks that differ are not modelled.
- The new `webauthn-time-cases.json` corpus has 120 vectors. No earlier vector changes its result.

## Draft 01: the time of the signing service

- The reference model of the service now keeps the latest reading of its clock, also one seen while time is unavailable, and keeps it across a restart. A reading earlier than the latest one, or a value that is not a safe integer of 0 or more, makes time unavailable until a recovery. Before, the time was taken as given, so an authorization that had expired could be used and renewed again after an earlier reading, and the signer was invoked.
- While time is unavailable the model admits, dispatches, renews and completes nothing and discloses no completed result. The new states are `clock-unavailable` and, for a completion whose retention deadline is not a safe integer, `deadline-unrepresentable`. Before, such a completion was `completed`.
- The time of the RSA exception now also keeps its latest reading, across a restart too. Before, an RSA operation could start after the deadline had been seen when a later reading was before it.
- Three rules are less strict. First, a value that is no time, such as a fraction, a text or a number above the safe integers, now erases no result. Before, such a value that compared as later than the retention deadline erased the result; now the result can be disclosed after a recovery within the deadline.
- Second, such a value now stops no reservation at dispatch. Before, a value that compared as later than the expiry of the authorization stopped the reservation as `authorization-expired`; now the reservation is kept and the signer can be invoked after a recovery within the expiry.
- Third, a request that is refused while time is unavailable changes no state. A refused renewal does not end the current SAD or shorten its expiry, a refused submission can be admitted later, and the retention of a result starts at the completion that is accepted after the recovery. Before, each of these took effect at once. Another result than the first one delivered is still refused as `immutable-result`, also after a restart.
- The draft states the cost: one wrong reading far in the future expires every authorization, erases every completed result with an earlier deadline and stops admission until the clock reaches it.
- The new `service-time-cases.json` corpus has 180 vectors. No earlier vector changes its result.

## Draft 01: the readings of the platform clock

- The proposed remote-key boundary now keeps the latest time of all clock readings, also of those seen while the clock is unavailable, and keeps it across a restart. A recovery with an earlier time leaves the clock unavailable. Before, such a reading was not kept, so a recovery with an earlier time could disclose a result again after a time beyond its deadline had been seen, and could admit a new request.
- A completed result is now erased as soon as a reading has reached its deadline, also while the clock is unavailable. Before, it was erased only at the recovery.
- The draft now says what a reading is, a safe integer of 0 or more in whole seconds, that any other value makes the clock unavailable, and that the start time is a reading too.
- The draft states the cost: one wrong reading far in the future erases every completed result with an earlier deadline and withholds disclosure and admission until the clock reaches it.
- The new `clock-reading-cases.json` corpus has 128 vectors. No earlier vector changes its result.

## Draft 01: the bytes of an ML-DSA signature for CMS

- New: a client can state that its document is for a CMS signature, with a member `cms` in the held state or in the record before submission. The document is then checked under RFC 9882 and RFC 5652 before the hash of the request: it must be the signed attributes with the tag of a SET OF, with a content-type and a message-digest that fit the content, or the content itself when there are no signed attributes. The 16 new results are in the table of the order of the rules.
- A digest algorithm that RFC 9882 does not list for the parameter set is refused. That is a rule of this profile; the RFC only allows a verifier to refuse it.
- A request without the member has the same result as before. A pass does not show that the SignedData is valid: the other fields of the SignerInfo and other attributes are not checked, and content that itself looks like signed attributes is not refused.
- The new `cms-input-cases.json` corpus has 230 vectors with the published signatures of RFC 9882 Appendix B. No earlier vector changes its result.

## Draft 01: the usage period of the private key

- The validity check now reads the privateKeyUsagePeriod extension of the selected certificate and refuses a private key outside that period. New results are `private-key-period-malformed`, `private-key-period-empty`, `private-key-not-yet-usable` and `private-key-period-ended`. Before, the extension was not read, so a key whose period had ended could be `valid`. The refusals are rules of this profile: they follow RFC 3280 section 4.2.1.4, which RFC 5280 has replaced, and RFC 5280 has the syntax only.
- The check of a signing request, the check before submission and the readers of a signing response and of a polling answer call the validity check and pass these results on.
- The extension is not read in the certificates of a chain, and the draft says why.
- The new `private-key-period-cases.json` corpus has 123 vectors, and the new `second-extension-cases.json` corpus has 5 for behavior that does not change. No earlier vector changes its result.

## Draft 01: certificates without revocation information

- The certified key now reads the noRevAvail extension of RFC 9608. A certificate that has it together with basicConstraints with cA true, CRL Distribution Points, Freshest CRL or an `id-ad-ocsp` access method is refused with the new result `revocation-extension-conflict`, as section 3 of the RFC requires of a relying party. Before, it was `certified`. A noRevAvail whose value is not a DER NULL, and an Authority Information Access beside it that cannot be read, now give `malformed-der`. Every check that reads the certified key passes these results on.
- The chain check now refuses an issuer with noRevAvail, also a self-signed last element, with the new result `chain-revocation-extension-conflict`. Before, such a chain could be `chain-consistent`.
- A certificate that is accepted with noRevAvail is not shown to be unrevoked: this component still checks no revocation.
- New: the table of the order of the rules in the draft has a row for the certificate chain, and the check compares it with the code.
- The new `no-revocation-cases.json` corpus has 119 vectors, and the new `refusal-input-cases.json` corpus has 4 for behavior that does not change. The certificates of the first are signed with a published test key, as its note says, and are not trust anchors. No earlier vector changes its result.

## Draft 01: names and statements in a credential response

- The certificate selection now compares `cert/issuerDN` and `cert/subjectDN` with the certificate. New results are `issuer-dn-malformed`, `issuer-dn-mismatch` and `issuer-dn-reversed`, and the same three with `subject-dn`. Before, the names were not read, so a response with the name of another person or issuer could be `selected`. A value of the certificate in another type than TeletexString, UTF8String, PrintableString, IA5String, NumericString, VisibleString, BMPString and UniversalString, is not compared with text: a response can state any text for it, and the result says `not-compared`. The same holds for a TeletexString with a control octet. When a TeletexString and the text both have a character that PrintableString lacks, they are not compared either, so another name with such a character is not refused.
- The certificate selection now refuses a response to a request with `certInfo` true that has no `cert/issuerDN` or no `cert/subjectDN`, with the new results `issuer-dn-missing` and `subject-dn-missing`. Before, such a response could be `selected`. The validity check, the reader of a `credentials/info` reply and the reader of a credential list pass these results on.
- The certificate selection now refuses a value in `cert/qcStatements` or `cert/policy` that the certificate does not have. New results are `qc-statements-malformed`, `qc-statements-mismatch`, `policy-malformed` and `policy-mismatch`, and `malformed-der` when the response has the member and the extension cannot be read. Before, the two members were not read, so a response could be `selected` that claimed a qualified certificate without a basis in the certificate.
- A `selected` result now has `issuerDN`, `subjectDN`, `qcStatements` and `policy`, which say what the response showed for each member.
- The draft now says that an application takes names, statements and policies from the certificate, and that their agreement does not show that a certificate or signature is qualified. Its table of the order of the rules now also has the three results of the certified key for signature algorithm fields and names, which it lacked, and the check fails when a row of that table and the results of the code differ in a name or in their order. The row for the challenge reply is corrected: `response-refused` now stands before `challenge-malformed`, because the status is tested first and the body of a refused reply is not read. No result changes.
- The new `reply-names-cases.json` corpus has 282 vectors. It also lists 55 results of earlier vectors that are superseded; each of them asks for `certInfo` and has no names, and its list `copies` gives the two names with which the vector has its earlier result. `credential-info-cases.json`: `chain-end-entity-first`, `chain-one-element`, `single-one-element`, `cert-status-absent`, `serial-number-lower-case`, `serial-number-leading-zero`, `key-len-not-compared`; `validity-cases.json`: `csc-fields-match`, `valid-to-one-second-off`, `valid-from-one-second-off`, `valid-from-as-utctime-text`, `valid-to-absent-cert-info-true`, `order-csc-field-before-clock`, `valid-from-year-0050-differs-from-1950`; `certificate-der-cases.json`: `serial-00ff-as-FF`, `serial-00ff-as-00FF`, `serial-zero-as-0`; `credential-list-cases.json`: `cert-info-true`, `info-chain-end-entity-first`, `info-chain-one-element`, `info-single-one-element`, `info-cert-status-absent`, `info-serial-number-lower-case`, `info-serial-number-leading-zero`, `info-key-len-not-compared`, `authorization-both-absent`, `authorization-scal-2`, `authorization-scal-1`, `authorization-scal-2-multisign-1`, `authorization-scal-1-multisign-5`, `authorization-multisign-1`, `authorization-multisign-5`, `authorization-multisign-above-2-to-53`, `authorization-chain-scal-2-multisign-5`; `credential-authorization-cases.json`: `both-absent`, `scal-2`, `scal-1`, `scal-2-multisign-1`, `scal-1-multisign-5`, `multisign-1`, `multisign-5`, `multisign-above-2-to-53`, `chain-scal-2-multisign-5`; `discovery-reply-cases.json`: `credential-200`, `credential-200-chain`, `credential-200-certificate-status-absent`, `request-certificates-absent`, `request-auth-info-false`, `request-other-members-not-read`; `check-order-cases.json`: `validity-malformed-before-missing`, `validity-empty-before-missing`, `validity-from-missing-before-to-malformed`, `validity-from-malformed-before-to-missing`, `validity-from-mismatch-before-to-missing`, `validity-fields-before-clock`. These files do not change, and a consumer that replays them takes the new results from the list. The notes of those vectors describe the earlier results.
- The certificates of this corpus are signed with a published test key, as its note says, and are not trust anchors.

## Draft 01: serial numbers and names of a certificate

- The certified key now refuses a serial number whose value is longer than 20 octets with `malformed-der`. Before, such a certificate could be `certified`. The chain check gives `chain-malformed` for one in an issuer and in a last element that is not self-signed. Before, such an array could be `chain-consistent`. The serial number of a self-signed last element has no limit.
- An authorityKeyIdentifier whose authorityCertSerialNumber is empty or not minimal can no longer be read. The results are `malformed-der` in the selected certificate and `chain-malformed` in a chain. Before, it was read, and the results could be `certified`, `chain-consistent` or `chain-key-identifier-mismatch`.
- The certified key now refuses an octet above 0x7f in an rfc822Name, dNSName or uniformResourceIdentifier of a subjectAltName or of authorityCertIssuer. In a subjectAltName it also refuses an empty string name, a dNSName of one space, an iPAddress that is not 4 or 16 octets, a uniformResourceIdentifier without a scheme or without a part after it, an rfc822Name without text on both sides of its last "@", with "<" in front or with ">" or ")" at the end, control characters in a dNSName or uniformResourceIdentifier, a space in the latter, and 0x00 in an rfc822Name. The result is `malformed-der`. Before, such a certificate could be `certified`. The chain check applies the first of these rules to authorityCertIssuer with `chain-malformed`.
- The draft now states that the full syntax of a name is not checked, and that `certified` does not mean that a name is well formed.
- The new `serial-name-cases.json` corpus has 145 vectors. It also lists 4 results of earlier vectors that are superseded. `general-names-cases.json`: `san-dns-name-characters`, `san-ip-address-three-octets`; `tbs-structure-cases.json`: `san-dns-name-empty`; `extension-value-cases.json`: `san-empty-string-name`. These files do not change, and a consumer that replays them takes the new results from the list. The notes of those vectors describe the earlier results.
- The new certificates of this corpus are signed with a published test key, as its note says, and are not trust anchors.

## Draft 01: recognized extensions that are not critical

- The certified key now reads authorityKeyIdentifier, subjectKeyIdentifier and subjectAltName also when they are not critical, and refuses a value that cannot be read with `malformed-der`. Before, only a critical one was read, so such a certificate could be `certified`. In a chain the end entity gave `chain-malformed` or an earlier fault of the chain for an unreadable authorityKeyIdentifier, and now gives `malformed-der`.
- The certified key now refuses a pathLenConstraint without cA, or without keyCertSign when keyUsage is present, with `certificate-role-invalid` also when basicConstraints is not critical. Before, such a certificate could be `certified`.
- The chain check now reads the authorityKeyIdentifier of a last element that is not self-issued, and gives `chain-malformed` when it cannot be read. Before, it was not read, so such an array could be `chain-consistent`.
- The new `extension-value-cases.json` corpus has 116 vectors. It also lists 53 results of earlier vectors that are superseded. `key-identifier-cases.json`: `aki-authority-cert-issuer-without-serial`, `aki-serial-without-authority-cert-issuer`, `aki-fields-out-of-order`, `aki-fields-order-1-2-0`, `aki-trailing-data`; `critical-extension-cases.json`: `aki-non-critical-malformed`, `san-non-critical-tag-9`; `general-names-cases.json`: `san-dns-name-constructed-non-critical`, `san-directory-name-primitive-non-critical`, `san-other-name-primitive-non-critical`, `san-other-name-without-oid-non-critical`, `san-other-name-type-id-0x80-non-critical`, `san-other-name-type-id-unterminated-non-critical`, `san-other-name-without-value-non-critical`, `san-other-name-three-members-non-critical`, `san-other-name-value-tag-1-non-critical`, `san-other-name-value-two-elements-non-critical`, `san-directory-name-two-names-non-critical`, `san-directory-name-set-non-critical`, `san-registered-id-not-der-non-critical`, `san-registered-id-empty-non-critical`, `san-other-name-long-form-length-non-critical`, `san-other-name-constructed-string-non-critical`, `san-empty-sequence-non-critical`, `aki-issuer-empty-non-critical`, `aki-issuer-empty-chain`, `aki-issuer-form-chain`, `ca1-not-self-issued-aki-issuer-empty-chain`; `name-form-cases.json`: `san-directory-name-order-non-critical`, `san-directory-name-name-set-non-critical`, `san-directory-name-rdn-sequence-non-critical`, `san-directory-name-rdn-empty-non-critical`, `san-directory-name-atv-set-non-critical`, `san-directory-name-atv-one-member-non-critical`, `san-directory-name-atv-three-members-non-critical`, `san-directory-name-atv-type-integer-non-critical`, `san-directory-name-type-0x80-non-critical`, `san-directory-name-type-unterminated-non-critical`, `san-directory-name-type-empty-non-critical`; `basic-constraints-cases.json`: `path-length-0`, `path-length-127`, `path-length-128`, `path-length-256`, `path-length-without-ca`, `authority-key-identifier-malformed`, `subject-key-identifier-malformed`, `subject-alt-name-malformed`; `certificate-role-cases.json`: `path-length-without-ca-non-critical`, `path-length-without-cert-sign-non-critical`, `chain-authority-key-identifier-malformed`, `chain-one-element-authority-key-identifier-malformed`, `chain-one-element-subject-key-identifier-malformed`, `chain-order-role-before-key-identifiers`. These files do not change, and a consumer that replays them takes the new results from the list. The notes of those vectors describe the earlier results.

## Draft 01: signature algorithm fields and names of a certificate

- The certified key now refuses a certificate whose tbsCertificate `signature` field differs from signatureAlgorithm, or in which both have parameters with an ML-DSA, SLH-DSA or HashSLH-DSA identifier. The new result is `signature-algorithm-mismatch`. Before, such a certificate could be `certified`, and only the chain check compared the fields, so nothing did in `certificates` "single" mode. For an end entity in a chain the new result replaces `chain-algorithm-mismatch` for these faults.
- The certified key now refuses a certificate whose signature algorithm is HashML-DSA, with the new result `signature-algorithm-not-allowed`. RFC 9881 section 8.3 says that this mode must not be used. Before, such a certificate could be `certified`, and only the chain check refused it, when the array had its issuer.
- The chain check now gives `chain-algorithm-mismatch` for a last element that is not self-issued when its two signature algorithm fields differ, have parameters with one of the identifiers above, or name HashML-DSA. Before, those fields were checked only when the issuer of the element was in the array, so such an array could be `chain-consistent`.
- The certified key now refuses an empty issuer, an empty subject without a critical subjectAltName, and an empty subject with cA or cRLSign. The new result is `certificate-name-invalid`. Before, empty names were accepted.
- The chain check now refuses an issuer element with an empty issuer or subject, with the new result `chain-name-invalid`. Before, an array that ended in a CA with an empty issuer could be `chain-consistent`; an empty subject gave `chain-name-mismatch`.
- The three results of the certified key come after `certificate-role-invalid` and before `unsupported-critical-extension`, so a certificate that also has one of the later faults, such as an extended key usage without a purpose for documents, an expired validity period or a fault of its chain, now gives the new result.
- The new `certificate-fields-cases.json` corpus has 142 vectors. It also lists 13 results of earlier vectors that are superseded. `chain-cases.json`: `tbs-and-outer-algorithm-differ`, `algorithm-parameters-present`; `critical-extension-cases.json`: `san-critical-empty-subject`; `name-form-cases.json`: `issuer-empty`; `tbs-structure-cases.json`: `signature-fields-differ`, `signature-fields-differ-chain`; `primitive-der-cases.json`: `parameter-null`, `parameter-false`, `parameter-true`, `parameter-null-chain`; `tag-comparison-cases.json`: `outer-signature-parameters-tag-05`; `check-boundary-cases.json`: `self-signed-algorithms-differ`; `repeated-extension-cases.json`: `issuer-twice-before-pairs`. These files do not change, and a consumer that replays them takes the new results from the list.
- The new certificates of `slh-dsa-chain-cases.json`, `issuer-key-usage-cases.json` and `basic-constraints-cases.json` are signed with published test keys, as their notes say, and are not trust anchors.

## Draft 01: RSA-PSS parameters

- The new `pss-parameter-cases.json` corpus has 180 vectors on the RSA-PSS parameters of a request, its hash, the deadline of the RSA exception and the comparison with the selected key. No rule or result changes, and the existing vectors do not change.
- The draft now states that an explicit saltLength of 20 or trailerField of 1 is refused, in a request and in the parameters of a certified key. The check already refused both.

## Draft 01: basicConstraints of the selected certificate

- A basicConstraints extension of the selected certificate that cannot be read, such as one with an explicit cA FALSE, now gives `malformed-der` also when it is not critical. Before, only a critical one did: a certificate with a non-critical one could be `certified`, or gave the result of another fault, which now comes after `malformed-der`. A correct one keeps its result. The other recognized extensions that are not critical are still not read.
- The new `basic-constraints-cases.json` corpus has 79 vectors. It also lists two results of earlier vectors that are superseded, both by `malformed-der`: `basic-constraints-non-critical-malformed` in `critical-extension-cases.json` was `certified`, and `cert-sign-malformed-non-critical` in `certificate-role-cases.json` was `certificate-role-invalid`. The two files do not change, and a consumer that replays them takes the new results from the list.

## Draft 01: keyUsage of an issuer in a chain

- The chain check now refuses an issuer whose keyUsage has keyEncipherment, dataEncipherment, keyAgreement, encipherOnly or decipherOnly, with the new result `chain-issuer-key-usage`. RFC 9881 section 5 and RFC 9909 section 6 say that a certificate with an ML-DSA or SLH-DSA key must not have them. Before, these bits were not checked, so an array with such an ML-DSA issuer could be `chain-consistent`, or gave a later result of the pair. The validity check of the CA elements gives the new result too.
- The new `issuer-key-usage-cases.json` corpus has 54 vectors. The existing vectors do not change.

## Draft 01: SLH-DSA issuers in a chain

- The chain check now verifies a certificate that is signed with one of the 12 pure SLH-DSA parameter sets of RFC 9909, and a self-signed root with such a key. Before, the check stopped at an SLH-DSA issuer with `chain-unsupported`. Now such an issuer gets the results of an ML-DSA issuer, so the array can give `chain-consistent`, which is more favourable, and also `chain-malformed`, `chain-algorithm-mismatch`, `chain-name-mismatch`, `chain-signature-invalid`, `chain-issuer-not-ca`, `chain-path-length` and `chain-key-identifier-mismatch`. The validity check of the CA elements then runs on it too.
- A HashSLH-DSA issuer key still gives `chain-unsupported`, and so does an SLH-DSA key in a runtime that has no SLH-DSA. The key of the signer must still be ML-DSA.
- The new `slh-dsa-chain-cases.json` corpus has 99 vectors. The existing vectors do not change.

## Draft 01: limits of the checks

- The new `check-boundary-cases.json` corpus has 103 vectors on the limits of the existing checks, such as the last day of each month and the shortest form of a length. No rule or result changes. The existing vectors do not change.
- The new `element-bound-cases.json` corpus has 27 vectors with elements that end after their parent or are absent, null values, and some inputs with two faults. No rule or result changes. The existing vectors do not change.
- An element with universal tag 0, octet 0x00 or 0x20, is now refused wherever a certificate or a private key is read, because DER does not have it. The results are `malformed-der`, `chain-malformed` and `malformed-key`. Before, it was accepted as the value of a name attribute, of a private key attribute or of an otherName that is read, and as the parameter of signatureAlgorithm. As the parameter of a key algorithm it gave `spki-parameters-present` or `private-key-parameters-present`. The content of an extension that is not read is still not looked at.
- The new `tag-comparison-cases.json` corpus has 89 vectors with tag 0, with tags below and above the expected one, and with other values on the two sides of an equality. The existing vectors do not change.

## Draft 01: renewing a SAD

- New: the client checks a `credentials/extendTransaction` request before it sends it, and reads the reply. The new result is `renewal-sad-mismatch`. `hashes` is always required, although CSC requires it only for `SCAL` "2".
- The check before submission accepts a record with renewals after the reply that gave the SAD, and compares the signing request with the last SAD that was granted. Before, such a record gave `record-authorization-invalid`. After a lost or refused renewal the client can still submit with the SAD that it holds; the service decides whether it is valid.
- The check before submission gives `time-unavailable` for a record in which the `credentials/authorize`, `credentials/authorizeCheck` or token request was sent after the submission. Before, such a record was `submittable`, also when its authorization had expired, because the lifetime counts from the time of sending. The same rule holds for a renewal, which also must not be sent before the exchange that precedes it.
- The check of the `oauth2/authorize` request refuses the parameter `request` with `oauth-request-invalid`. Before, it was ignored as an unknown parameter and the request was `requestable`, although a server that supports RFC 9101 uses only the parameters inside that Request Object and not the credential and hash that were compared. The checks of the answer, the token request and the token reply, and the check before submission, refuse such a request too. The new `request-object-cases.json` corpus has 22 vectors.
- The draft now says that an extension that occurs twice in any element of a chain gives `chain-malformed`. The check always refused it, but the draft named the rule for the selected certificate only, so an implementation of the text could accept a CA certificate with two keyUsage extensions.
- The draft now says that the extensions field of a certificate is constructed, and names every result of the returned signature, with those of an absent or null member and of a reply that is not an object. The results do not change.
- The draft now says that a certificate element with a tag number above 30 or with more than 65535 octets of content is refused, that the second limit holds for the whole certificate, and that both hold for an imported private key too. Both are limits of this profile; the results do not change.
- The draft now says that the import of a private key with only the expandedKey computes t from rho, s1 and s2 and refuses a `t0` or `tr` that differs. The results do not change.
- The draft now lists the results of the `credentials/getChallenge` request and its reply in the order of their rules, and says that the identifiers of `auth/objects` are compared as exact strings and that a reply that is not an object gives `response-status-invalid`. The results do not change.
- The new `renewal-cases.json`, `repeated-extension-cases.json`, `challenge-recheck-cases.json`, `element-form-cases.json`, `expanded-key-cases.json`, `extensions-field-cases.json` and `signhash-member-cases.json` corpora have 147, 12, 14, 33, 3, 3 and 10 vectors, some of them with the public RFC 9881 test keys. The existing vectors do not change.
- New: the client checks a request to `oauth2/pushed_authorize` before it sends it, reads the reply, and checks the `oauth2/authorize` request with the `request_uri` that follows. The new results are `request-pushed`, `pushed-reply-malformed`, `request-uri-mismatch` and `request-uri-expired`.
- The check before submission accepts a record with a pushed exchange and checks the answer and the token request and reply against the pushed parameters. Before, such a record gave `oauth-request-invalid`. A `request_uri` without a pushed exchange is still refused.
- A record of a direct request that also has a member `pushed` is now refused. Before, that member was not read.
- The draft now states three rules that the checks already applied: the held authorization and both requests of a renewal must be objects, the one hash must not be empty, and a time must be a safe integer of 0 or more. No result changes.
- The new `pushed-request-cases.json`, `high-tag-cases.json` and `default-lifetime-cases.json` corpora have 135, 2 and 4 vectors, the second with certificates signed with a public RFC 9881 test key. The existing vectors do not change.
- New: a client that supports RFC 9207 can give the authorization server of its request to the checks of the answer and the token request. An `iss` that is not the issuer identifier of that server, or that is absent although the server is known to send it, gives `authorization-issuer-mismatch`, also in an error, and an input that is not valid `authorization-server-invalid`. Without the input `iss` is still ignored.
- The check before submission reads a member `server` of the `oauth2code` part of a record, and compares it with the issuers in the `/info` reply. Before, that member was not read, so a record in which it is not valid or does not agree was `submittable`.
- The draft now says that the code challenge must be canonical base64url with the unused bits zero, and that the one hash of an `oauth2/authorize` request must not be empty in either form and must be canonical base64 with padding in `authorization_details`. The results do not change.
- The new `answer-issuer-cases.json` and `details-hash-cases.json` corpora have 90 vectors and 1 vector. The existing vectors do not change.
- New: before the client sends or pushes an `oauth2/authorize` request with `authorization_details`, it checks that the `/info` reply does not deny the support. The new result is `authorization-details-unsupported`. A request with `scope` is not affected.
- The check before submission makes this comparison in the step of the request, direct or pushed. Before, a record with `authorization_details` was `submittable` although `/info` has `oauth2` or `oauth2Issuer` with a false or absent `supportsRar`, although no entry of `oauth2Servers` that the client can have used has a true one, or although `supportedHashTypes` does not contain "dtbsr". Now these give `authorization-details-unsupported`, and a wrong type of `supportsRar` or `supportedHashTypes` gives `service-info-malformed`.
- The draft now says that a token for a credential of mode "explicit" is refused in the step `pushed-request` when the request was pushed. The results do not change.
- The new `server-support-cases.json` corpus has 148 vectors. The existing vectors do not change.
- New: a record of the check before submission can hold `bearer`, the access token for the `Authorization` header of the signing request. A value that is not a bearer token of RFC 6750 gives the new result `signing-bearer-invalid`. For "oauth2code" without `SAD` it must be the access token that was granted, or the result is `signing-authorization-missing`. Before, the member was not read, so such a record was `submittable`. A record without it gives the same results as before.
- A `signatureQualifier` in the credential entry of `authorization_details` that is not a string gives `authorization-details-invalid`, in the check of the request and in every later check that takes the request. Before, its type was not checked.
- The draft now says that a server input that is not valid is taken as not named when the support for `authorization_details` is checked, and why a `signatureQualifier` is not compared with the one of the credential. The results do not change.
- The new `signing-bearer-cases.json` corpus has 111 vectors. The existing vectors do not change.
- New: a record of the check before submission can hold `earlier`, the signing requests that the client has already sent under the same authorization. A record with such a request gives the new result `authorization-used`, also when the service refused that request, except for the repeated request of section 4: with the client-ID lookup and mode "A", and the same members and values except for `SAD`. An `earlier` that is not an array of objects gives `record-malformed`. Before, the member was not read, so such a record was `submittable`. A record without it gives the same results as before.
- The new `earlier-request-cases.json` and `authorization-form-cases.json` corpora have 103 and 13 vectors. The second checks existing rules and changes no result. The existing vectors do not change.
- New: the client can read the response to a submission and the polls after it against the record of that submission, with `checkOutcome` in `tools/outcome.mjs`. The held state, the request and the `responseID` then come from one place. The new result is `exchanges-malformed`. In this check the client-ID form of polling needs the client-ID lookup setting, a `userID` beside that form or a `clientData` that is not a string gives `poll-request-invalid`, and the first accepted signature decides also after a lost or refused answer. The separate checks of the response and of a poll do not change.
- The new `outcome-cases.json` corpus has 104 vectors. The existing vectors do not change.
- New: the client can check its request to revoke an access token that it no longer wants to use, at `oauth2/revoke` or `auth/revoke`, and read the reply, with `tools/revocation.mjs`. The new results are `revocation-malformed`, `revocation-token-missing`, `revocation-request-invalid`, `revocation-token-mismatch`, `revoked` and `revocation-refused`. A SAD has no revocation in CSC, so "explicit" gives `authorization-method-unsupported`.
- The check before submission reads a member `revocation` of a record. When it was sent at or before the time of the submission the new result is `authorization-revoked`, whatever the reply was, and another form gives `record-malformed`. Before, that member was not read, so such a record could be `submittable`.
- The new `revocation-cases.json` corpus has 148 vectors. The existing vectors do not change.
- The new `parser-form-cases.json` corpus has 72 vectors on the form of a certificate and a private key and on the sizes of a returned key and signature. No rule or result changes. The existing vectors do not change.
- New: the client can take the credential from a `credentials/list` reply, with `readCredentialList` in `tools/credlist.mjs`. It checks the request, finds the one entry with the wanted `credentialID`, and runs the certificate selection on it. The new results are `request-credential-info-invalid`, `list-malformed`, `credential-not-listed`, `credential-info-missing` and `credential-info-repeated`. A selected entry gives the `credentials/info` request and reply for the later checks, which do not change.
- The new `credential-list-cases.json` corpus has 189 vectors. The existing vectors do not change.
- The client can now also check its request to revoke a refresh token that came in the token reply. Before, a request with that token gave `revocation-token-mismatch`, or `revocation-token-missing` when the reply had no usable `access_token`; now it gives `requestable`. `revocation-token-missing` is now only for a reply that has neither token as a nonempty string, so for a reply with only a refresh token a later fault gives its own result.
- The draft now says that the client revokes both tokens, with one request for each, because the revocation of the access token leaves the refresh token valid.
- The new `refresh-revocation-cases.json` corpus has 94 vectors. The existing vectors do not change.

## Draft 01: results and order of the checks

- The draft now lists the results of the certified key, the certificate selection, the validity check, the returned signature, the key binding and the post-quantum statement in the order of their rules, and names the results of the chain check. It says that a fault in the end entity comes before the length of the array, and that the periods of the CA elements are read one element after the other. The results do not change.
- The draft now says in which order the checks of the signing request, the OAuth requests and their replies are made, which result an absent `code_challenge` or `code_verifier` and a wrong `numSignatures` give, and that each value of an `oauth2/authorize` request that is read must be a string.
- The draft now says that the client ID after `sc1:` must be canonical base64url, and that the checks of a reply do not repeat the rules on `clientData`, `validity_period` and `response_uri`.
- The new `check-order-cases.json` corpus has 51 vectors, some of them with the public RFC 9881 test keys. The existing vectors do not change.

## Draft 01 snapshot: private key attributes, certificate role, service and credential information, signing requests and responses, polling, and credential authorization

- The attributes field of an imported private key must have the form of RFC 5958 in DER, and a fault gives `malformed-key` before the import. Before, the field was skipped, so a key whose attributes were not an encoding at all was bound.
- An empty field, an empty SET of values and an attribute type that occurs twice are accepted. What an attribute says is still not interpreted.
- The draft now says that the private key is read as DER, although RFC 5958 asks receivers to support BER. The results do not change.
- The new `private-key-attribute-cases.json` corpus has 50 vectors with the public RFC 9881 test keys. The existing vectors do not change.
- A signHash response with a `responseID` and no signature gives `response-pending` when the request had `operationMode` "A", or `response-id-malformed` when that `responseID` is not a nonempty string. Before, both gave `signatures-missing`, as a response in error does; a request of mode "S" still gets that result.
- A response with `outcomeState` gives `outcome-state` only for `unresolved` and `not-invoked` without a `signatures` member. Before, any value gave it, also beside a signature; now the others give `outcome-state-invalid`.
- The held request must name the algorithm of the selected key, without `hashAlgorithmOID` and `signAlgoParams`, and a known `operationMode`. Before, only its hash was compared. The new results are `request-algorithm-mismatch` and `request-mode-invalid`.
- The new `signhash-response-cases.json` corpus has 67 vectors that reuse existing signatures. The existing vectors do not change.
- A credentials/info response with a `SCAL` other than the strings "1" and "2", or a `multisign` that is not an integer of 1 or more, is refused with `scal-invalid` or `multisign-invalid`. Before, neither member was read.
- The certificate selection now reports whether the service says that it links the hash to the activation data (`linked` or `not-linked`) and whether `multisign` was present. Neither report refuses a response.
- The new `credential-authorization-cases.json` corpus has 32 vectors. The existing vectors do not change.
- The client now reads the answer to a `signatures/signPolling` request with its HTTP status and the ID of the poll. Before, such an answer had no check of its own, and only its body could be read, as an initial response. A 200 with a `responseID` and no signature gives `signatures-missing` here, although the same body means pending in an initial response.
- Status 202 gives `response-pending` and its body is not read. The new results are `poll-request-invalid`, `poll-request-mismatch`, `poll-status-invalid` and `poll-refused`, which carries the status.
- The new `signpolling-response-cases.json` corpus has 85 vectors that reuse existing signatures. The existing vectors do not change.
- The client now reads the response to `signatures/signHash` with its HTTP status and compares the `credentialID` of its request with the held one. Before, only the body was read, so a valid signature in the body of a 400 or 500 was accepted. Every status other than 200 now gives `response-refused` with the status, and a missing response gives `response-lost`. The other new results are `response-status-invalid` and `request-credential-mismatch`.
- The rules for a body alone do not change. They check neither the status nor the `credentialID`, so a client uses the check of the exchange.
- The new `signhash-reply-cases.json` corpus has 85 vectors that reuse existing signatures. The existing vectors do not change.
- New: before submission the client checks that the `/info` response of the service lists `signatures/signHash`, the ML-DSA identifier of the request and, for mode "A", asynchronous operation and `signatures/signPolling`. The result `supported` is a statement of the service about itself. The API version in `specs` is not checked.
- The new `service-info-cases.json` corpus has 71 vectors without a key or signature. The existing vectors do not change.
- New: the client reads the responses to `credentials/authorize` and `credentials/authorizeCheck` with the HTTP status: a 200 with a SAD gives `authorized`, a 202 with a handle gives `authorization-pending`. The lifetime of the SAD counts from the earliest time when the service can have issued it, a rule of this profile.
- New: before submission the client checks that the authorization was requested for the same credential and the same single hash and has not expired. The service still decides whether the SAD is valid.
- A signing request that is not an object gives `request-malformed` in this check and in the service information check.
- The new `authorization-cases.json` corpus has 161 vectors without a key, signature or real SAD. The existing vectors do not change.
- New: before it obtains the authorization, the client checks the `signatures/signHash` request itself: the one hash is the external μ under the certified key, and the algorithm, mode, `credentialID`, `clientData`, `validity_period` and `response_uri` have the required form. The result `ready` does not show that the service accepts the request or how it signs.
- The new `sign-request-cases.json` corpus has 80 vectors that reuse existing requests. The new `object-identifier-cases.json` corpus has 18 vectors for extension identifiers that were already refused. The existing vectors do not change.
- The client now reads the replies to `/info` and `credentials/info` with their HTTP status. Before, only the `credentials/info` body was read, so a certificate was selected from the body of a 401 or 500. Every status other than 200 now gives `response-refused` with the status, and no response gives `response-lost`. A 200 does not show that the contents are true or current.
- New: the client checks its `credentials/info` request before it reads the reply. Before, a `certInfo` that was not a Boolean, such as the string "true", was read as not requested, so `cert/serialNumber`, `cert/validFrom` and `cert/validTo` could be absent; now it gives `request-member-invalid`. The other new results are `request-credential-invalid` and `request-certificates-invalid`.
- The rules for these bodies alone do not change. They check neither the status nor the request, so a client uses the check of the reply.
- The new `discovery-reply-cases.json` corpus has 114 vectors that reuse existing bodies. The existing vectors do not change.
- A selected certificate whose keyUsage has keyCertSign while basicConstraints is absent or does not show cA: before, `certified`; now `certificate-role-invalid`. The verifier and the private key binding give the same result.
- A selected certificate with pathLenConstraint and without cA in a critical basicConstraints: before, `certified`; now `certificate-role-invalid`.
- A selected certificate with pathLenConstraint and cA in a critical basicConstraints, and a keyUsage without keyCertSign: before, `certified`; now `certificate-role-invalid`.
- The draft now says that a malformed basicConstraints, keyUsage or key identifier in a chain pair gives `chain-malformed`, and where in the order. The results do not change.
- The new `certificate-role-cases.json` corpus has 54 vectors with the public RFC 9881 test keys. The existing vectors do not change.
- New: the client checks its `credentials/authorize` request before it sends it: `auth/mode` of the `credentials/info` reply is "explicit", the credential, count and hash are those of the signing request, and `authData` holds only objects listed in `auth/objects`, and all of them when `auth/expression` is absent or empty. A wrong hash or count is so found before the user gives the authentication data and the service issues a SAD.
- A `credentials/info` reply without `auth/mode` is refused by this check with `auth-mode-invalid`, and "oauth2code" gives `authorization-method-unsupported`. The certificate selection does not change.
- The authentication values are never read. A nonempty `auth/expression` is not evaluated, and `hashAlgorithmOID` is not read. The result `requestable` does not show that the service will issue a SAD.
- The new `authorization-request-cases.json` corpus has 116 vectors without a key, signature or real authentication value. The existing vectors do not change.
- New: for a credential with `auth/mode` "oauth2code" the client checks its `oauth2/authorize` request before it sends the user there, with the scope "credential" or with `authorization_details`. The credential, count and hash must be those of the signing request. The hash is compared by its bytes, because the `hashes` parameter is base64url and the signing request base64.
- New: `code_challenge_method` must be "S256", a rule of this profile; CSC also permits "plain". `state` is not required; the draft gives the condition of RFC 9700 for a client that omits it. The other new results are `oauth-request-invalid`, `authorization-scope-invalid` and `authorization-details-invalid`.
- Secrets and tokens in this request are refused by name or ignored, and their values are never read.
- `sources.json` now pins RFC 7636.
- The new `oauth-authorization-request-cases.json` corpus has 191 vectors without a key, signature or real secret. The existing vectors do not change.
- New: the client reads the answer at the redirect URI. `state` must be the string of the request, and absent when the request had none. A name that RFC 6749 defines for this answer must not occur twice; any other name is ignored, also when it does. The new results are `code-received`, `authorization-refused`, `authorization-state-mismatch` and `authorization-answer-invalid`.
- New: the client reads the `oauth2/token` reply. The token type must be "Bearer" in any case, or the result is `token-type-unsupported`. When the request used `authorization_details`, the reply must have them too, and wherever they occur the granted credential and hash must be those of the request. The lifetime of the token counts from the sending of the token request, a rule of this profile.
- New: before submission the client checks that the token was requested for the same credential and the same single hash and has not expired. The service still decides whether the token is valid.
- `sources.json` now pins RFC 6749 and RFC 9700.
- The new `oauth-answer-cases.json` corpus has 212 vectors without a key, signature or real secret. The existing vectors do not change.
- New: the client checks its `oauth2/token` request before it sends it, because an authorization code can be used only once. The client, code, redirect URI and `authorization_details` must fit the first request and its answer, and the SHA-256 value of `code_verifier` must be its code challenge. Client authentication is not checked.
- The new results are `token-request-invalid`, `token-code-mismatch`, `token-redirect-mismatch`, `code-verifier-invalid` and `code-verifier-mismatch`.
- The new `token-request-cases.json` corpus has 113 vectors without a key, signature or real secret. The existing vectors do not change.
- New: before submission the client runs its checks in one order over one record of the signature, so a reply or request of another signature is refused where it names its request. The certificate validity is checked again at that time. The first step that does not pass gives its name and its result; `submittable` means that all passed.
- The new results are `submittable`, `record-malformed` and `record-authorization-invalid`. The existing checks can still be called alone; the caller must then give each of them the same data.
- The new `submission-cases.json` corpus has 135 vectors without a key, signature or real secret. The existing vectors do not change.
- New: the last check before submission compares the `SAD` value in the signing request with the SAD or token that was granted. It is required for "explicit" and for the client-ID lookup; without the lookup an "oauth2code" client can leave it out and send the token in the `Authorization` header, which is not checked. The new results are `signing-authorization-missing` and `signing-authorization-mismatch`.
- The new `signing-authorization-cases.json` corpus has 53 vectors without a key, signature or real secret.
- The new `oauth-answer-name-cases.json` corpus has 41 vectors without a key, signature or real secret.
- New: the client checks its `credentials/getChallenge` request before it sends it: the credential must be that of the signing request, and the authentication object must be a listed one, of any type. The new result is `challenge-object-unknown`.
- New: the client reads the reply with its HTTP status. Status 200 with a `challenge` gives `challenge-received`, and 201 or 204 gives `challenge-sent`, because CSC names both for a challenge that is sent out of band. A 200 without a usable challenge gives `challenge-malformed`. No result holds the challenge or shows that it is fresh.
- The new `challenge-cases.json` corpus has 98 vectors without a key, signature or real challenge.

## Draft 01 snapshot: certificate form and chain checks

- An extension whose identifier is not DER is refused. Before, a non-critical one was read as an unknown extension and skipped, so a certificate with a keyUsage of keyEncipherment alone, an extendedKeyUsage of id-kp-serverAuth alone or a repeated keyUsage written that way was certified; now it gives `malformed-der`. The same rule holds for every OBJECT IDENTIFIER that the certificate walk reaches.
- A BOOLEAN other than the one octet 0x00 or 0xff and a NULL with content are refused in the same places. Before, both were accepted as a signature algorithm parameter.
- The certified key refuses a signatureAlgorithm of more than two members and a signatureValue that is not a DER BIT STRING. Before, it accepted both. Only the chain check requires a signature without unused bits, as before.
- A fault in one of these values or fields gives `malformed-der`, and `chain-malformed` for a chain issuer.
- The certified key does not interpret the parameter of signatureAlgorithm; the chain check still requires it to be absent.
- A second extensions field is refused. Before, only the first was read, so a critical extension in a second one was not refused.
- After subjectPublicKeyInfo only issuerUniqueID, subjectUniqueID and extensions are accepted, each at most once, in this order and in its DER form, and the extensions field holds one SEQUENCE of at least one extension.
- The version field holds one INTEGER of value 1 or 2; unique identifiers need version 2 or 3 and extensions need version 3.
- A fault in the version, the unique identifiers or the extensions field gives `malformed-der`, before any keyUsage result, and `chain-malformed` for a chain issuer.
- The draft lists what the certified key does not check: that the version is 3, the content of a unique identifier, and that the two signature algorithm fields are equal, which the chain check compares.
- The issuer and subject of the selected certificate and of every chain element, and each directoryName that is read, must have the form of a Name: a SEQUENCE of RDNs, each a non-empty SET in DER order of AttributeTypeAndValue, each a SEQUENCE of exactly a DER OBJECT IDENTIFIER and one value; a fault gives `malformed-der`, and `chain-malformed` for a chain issuer.
- A directoryName that holds an empty Name is accepted.
- The draft lists what is not checked in a Name: the attribute value beyond the rules of the walk, whether the type is known, a type repeated in one RDN, and an empty issuer or subject.
- Each GeneralName of a critical subjectAltName, and of the authorityCertIssuer of every authorityKeyIdentifier that is read, must have the form of its choice, with the rules of the certificate walk inside a constructed name, a DER OBJECT IDENTIFIER and a constructed [0] of one element in otherName, one SEQUENCE in directoryName and a DER registeredID; a fault gives `malformed-der`, and `chain-malformed` in the chain check, which reads the authorityKeyIdentifier of each element below an issuer and of a self-issued last element.
- An empty authorityCertIssuer is refused in the same way.
- The draft lists what is not checked in GeneralNames: the characters of string names, the length of iPAddress, and, beyond the rules of the walk, the attribute values of a directoryName and the inside of x400Address and ediPartyName.
- The draft now says that an empty string name in GeneralNames is accepted, and that an extension value that is not read is not checked for valid BER either. The results do not change.
- A chain issuer with nameConstraints, policyConstraints or inhibitAnyPolicy gives `chain-unsupported`, critical or not. Before, one that was not critical was skipped, so a chain whose CA excludes the name of the signer gave `chain-consistent`, although path validation under RFC 5280 can refuse it.
- The draft now says that the certificatePolicies and policyMappings of an issuer are not checked when not critical, that an element is self-issued when its issuer and subject are byte-equal, and that a second of 60 is refused in a CA validity period too. These results do not change.
- New corpora, whose certificates were made with public test keys and prove nothing about a real issuer: `issuer-constraint-cases.json` (37 vectors), `primitive-der-cases.json` (91), `tbs-structure-cases.json` (92), `name-form-cases.json` (100) and `general-names-cases.json` (70); the existing corpora do not change.

## Draft 01 snapshot: certificate DER walk

- `cert/serialNumber` is compared by value with the serial number read as a DER INTEGER, so a negative serial number gives `serial-number-mismatch` with every string; the certified key result of such a certificate does not change.
- The certified key and the chain check walk every element of a certificate: a non-minimal length, an element beyond its parent, an empty or non-minimal INTEGER, a constructed form of a primitive universal type, or a SET OF out of order in the issuer or subject Name gives `malformed-der`, and `chain-malformed` for a chain issuer.
- The draft names these rules in place of the general words, and states that the form of times is left to the validity checks, that each extension value is checked only by the reader that uses it, listed by place, and that the character content of names is not checked.
- The new `certificate-der-cases.json` corpus has 63 vectors whose certificates were made with public test keys and prove nothing about a real issuer; the existing corpora do not change.

## Draft 01 snapshot: critical extensions

- The certified key refuses a critical extension that it does not process with `unsupported-critical-extension`; keyUsage, extendedKeyUsage, basicConstraints, the key identifiers and subjectAltName are recognized, and non-critical unknown extensions stay ignored.
- A critical basicConstraints, key identifier or subjectAltName has its value checked, and a fault gives `malformed-der`; their non-critical results do not change.
- An explicit critical FALSE, a BOOLEAN other than 0xff, and a keyUsage named bit list with trailing zero bits give `malformed-der`, and the keyUsage rule gives `chain-malformed` for a chain issuer.
- An extension that appears twice gives `repeated-extension`; the existing keyUsage and extendedKeyUsage results stay.
- The new `critical-extension-cases.json` corpus has 50 vectors whose certificates were made with public test keys and prove nothing about a real issuer; the existing corpora do not change.

## Draft 01 snapshot: extended key usage

- The certified key now reads extendedKeyUsage: a certificate whose list has none of id-kp-documentSigning, a caller-permitted purpose, anyExtendedKeyUsage, id-kp-emailProtection or id-kp-codeSigning (with digitalSignature or no keyUsage) gives `eku-not-document-signing`.
- The `certified` result of the certified key and the `selected` result of credential selection name the purpose that applied, or `unrestricted` without the extension; the other checks do not report it.
- A malformed extension makes the certificate malformed and a repeated one gives `repeated-extended-key-usage`, both before the keyUsage results.
- Credential selection, the validity and chain checks, signHash result acceptance, private key binding and the verifier take an optional settings argument with the permitted purposes, which never comes from the service.
- The new `eku-cases.json` corpus has 46 vectors whose certificates were made with a public test key and prove nothing about a real issuer; the existing corpora do not change.

## Draft 01 snapshot: chain validity at a given time

- A new check runs after the chain checks and reads the validity period of each CA element at a time in whole seconds since 1970, giving `chain-element-not-yet-valid` or `chain-element-expired` with the element index; success is `chain-valid-at-time`.
- A self-signed last element, a possible trust anchor, is not read, and the result says so; the end entity stays with the existing validity check.
- The result holds only for the time given, since a chain can expire before the service signs or the verifier checks.
- The new `chain-validity-cases.json` corpus has 29 vectors whose certificates were made with public test keys and prove nothing about a real issuer; the existing corpora do not change.

## Draft 01 snapshot: key identifiers in chains

- After the existing pair checks, an AKI keyIdentifier must equal the issuer SKI and an AKI authorityCertSerialNumber the issuer serial number when both values are present, or the result is `chain-key-identifier-mismatch`; absent values are not compared.
- The result means that a verifier building paths by key identifier or serial number may not build the chain; it does not show a false issuance, and a legal cross certificate can give it.
- Malformed AKI and SKI values of the compared pairs give `chain-malformed` at that step, and the results of chain-cases.json do not change.
- The new `key-identifier-cases.json` corpus has 22 vectors whose certificates were made with public test keys and prove nothing about a real issuer.

## Draft 01 snapshot: chain consistency

- In `certificates` "chain" mode the client checks that each element is issued by the next: equal signature algorithm fields, byte-equal names, a pure ML-DSA signature under the issuer key, and an issuer with cA, keyCertSign and an unexceeded pathLenConstraint.
- A CA key of another algorithm and an issuer critical extension other than basicConstraints and keyUsage give `chain-unsupported`, never `chain-consistent`; length, repeats and parsing are checked first, in that order.
- The result is no trust decision, a missing root is normal, and a failure leaves the certificate selection unchanged while the client does not pass that chain on as checked.
- A self-issued last element that does not verify under its own key gives `chain-unsupported`, since it can be a key rollover certificate.
- The new `chain-cases.json` corpus has 43 vectors whose variant certificates were made with public test keys and prove nothing about a real issuer.

## Draft 01 snapshot: returned signature acceptance

- The client accepts a completed one-hash `signatures/signHash` result only against the certificate, key, validity result and document bytes it held at submission; a later `credentials/info` response does not replace them.
- The request hash must be the external μ of the held document under the selected key, and `signatures` must be present, an array of one string of canonical standard base64 with the padding and length of the signature size, checked before decoding.
- The signature must verify as pure ML-DSA over the held document; a refused or missing result does not show that the service did not sign, and acceptance does not show sole control, consent or the time of signing.
- The new `signhash-result-cases.json` corpus has 32 vectors whose signatures were made with public test keys and prove nothing about a real signer.

## Draft 01 snapshot: certificate validity at signing

- Before submission the client checks the selected certificate against the trusted current time, from notBefore through notAfter inclusive, under RFC 5280 section 4.1.2.5.
- Certificate dates must use UTCTime through 2049 and GeneralizedTime from 2050 with seconds and Zulu time; other encodings, impossible calendar times, second 60 and an empty period are refused.
- Returned `cert/validFrom` and `cert/validTo` must name the same instants, a malformed one has its own result, and they are required when `certInfo` is true; `cert/status` valid does not replace the date check.
- The new `validity-cases.json` corpus has 43 vectors; the check does not establish the time at which an asynchronous service signs.

## Draft 01 snapshot: imported private keys

- The service binds an imported ML-DSA private key to a credential only when its parameter set and derived public key equal the certified key of the credential certificate.
- The key must be an RFC 5958 OneAsymmetricKey whose version matches the presence of `publicKey`, with an RFC 9881 ML-DSA identifier, absent parameters and a section 6 `privateKey` choice of the right size; a present `publicKey` must equal the derived key, and attributes are accepted without being interpreted.
- The import of a key with both a seed and an expandedKey is the section 8.2 seed consistency check; a changed K in an expandedKey alone is a stated limit.
- The new `private-key-cases.json` corpus has 35 vectors with the public RFC 9881 Appendix C.1 and C.4 test keys under the Revised BSD License.

## Draft 01 snapshot: credential certificate selection

- The client selects the signing certificate from the CSC `credentials/info` response under CSC API 2.2.0 sections 11.6 and 11.7, in a fixed order of checks.
- A response that is JSON null, a disabled, absent or unknown `key/status`, an array returned after `none`, an empty array, more than one element for `single`, base64 that is not canonical, a `key/algo` without the certificate algorithm, a `cert/status` other than `valid` and a different or missing serial number are refused, each with its own result.
- A client that asked for `none` has no certificate and stops with `no-certificate`; an absent `cert/status` leaves the status unknown and is not refused.
- The new `credential-info-cases.json` corpus has 32 vectors that name the certificates of `cert-key-cases.json` by id.

## Draft 01 snapshot: certified ML-DSA keys

- The client and the verifier take the certified identifier and public key from the selected certificate under RFC 9881 sections 2, 4 and 5, not from service metadata.
- A certificate certifies no key when its SPKI parameters are present, its key BIT STRING has unused bits or the wrong size, its keyUsage has a forbidden bit or none of the four allowed bits, or its DER has trailing bytes, a non-minimal length, a keyUsage BIT STRING that is not DER or a repeated keyUsage.
- A key whose keyUsage has keyCertSign or cRLSign but neither digitalSignature nor nonRepudiation is refused for document signatures with `not-document-signing`.
- The new `cert-key-cases.json` corpus has 54 vectors built from the RFC 9881 example certificates under the Revised BSD License, with an RSA-PSS certificate that the service reports as ML-DSA refused as `not-ml-dsa`.

## Draft 01 snapshot: post-quantum claim vectors

- A verifier may call a returned result post-quantum only when the identifier certified for the selected key is pure ML-DSA, the reported identifier equals it, the public key and signature have their FIPS 204 sizes, and the signature verifies over the document with the empty context.
- A signature that verifies only under a non-empty context, a signature over the 64 μ bytes taken as the message, and an RSA or RSA-PSS result earn no post-quantum statement.
- The new `pq-claim-cases.json` corpus has 30 vectors with the results `claim-allowed`, `not-ml-dsa`, `identifier-mismatch`, `public-key-length`, `signature-length` and `signature-invalid`; its Wycheproof material is under Apache-2.0.

## Draft 01 snapshot: external μ vectors

- The edition label is draft-01 in `draft.json`, `draft.md`, `README.md` and `package.json` (`0.1.0-draft.1`); rules and result codes of draft 00 are unchanged.
- The new `mu-cases.json` corpus has 24 external μ vectors for ML-DSA-44, ML-DSA-65 and ML-DSA-87 from ACVP and Wycheproof test data, and a consumer may rely on each μ being recomputed from its public key, message and empty context and on each accepted signature verifying as pure ML-DSA.
- Each external μ vector names the party that finds it: the client declines a μ made with another key's tr or a non-empty context, the verifier rejects a μ signed as the message, and the service's signing tuple check declines a 63- or 65-byte input with the existing `unsupported` result.
- A client should compute μ from the certified public key and the document, with the empty context, before it submits a protected ML-DSA request, because the service cannot detect a wrong μ.
- Signature bytes cannot show that the signer ran `Signμ`, so verified selected-key `Signμ` evidence stays required before reservation and before invocation.
- `mu-cases.json` is upstream test data, not CC0: its ACVP material is under the NIST software notice in `LICENSES/NIST-Software.txt` and its Wycheproof material under Apache-2.0.
- The check needs Node.js 24.15 or later for its built-in ML-DSA verification and SHAKE256.

## Draft 00 snapshot

- The edition label restarted at draft-00 after draft 19 and advances only when the CertConcord framework selects a new revision of this component.
- A protected pure ML-DSA request is admitted only with verified selected-key evidence that the signer enforces `Signμ`, checked before reservation and again before invocation; an advertised ML-DSA OID alone declines as `key-incompatible`, and loss of the evidence before dispatch stops with zero signing calls.
