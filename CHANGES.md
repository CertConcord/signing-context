# Changes

Changes that a consumer of this component can see, newest first.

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
