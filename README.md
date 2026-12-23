# Protected Signing Operation Context

Focused interface requirements for binding an authorized key and exact signing input, declaring enforcement capabilities, and reconciling a lost result in experimental signing APIs.

**Draft 01, a working proposal.** The edition advances only when the CertConcord framework selects a new revision of this component, not with each pull request.

[Draft](draft.md) defines the technical scope and limits. [Sources](sources.json) pins the upstream documents. [Cases](cases.json) contains replayable positive and negative synthetic vectors, [host cases](host-cases.json) replay the host mapping, [origin cases](origin-cases.json) replay a proposed same-client browser origin gate, [remote cases](remote-cases.json) replay a proposed remote-key execution boundary, [external μ cases](mu-cases.json) check measured ML-DSA external μ inputs and signatures, [post-quantum claim cases](pq-claim-cases.json) check when a returned result may be called post-quantum, [certified-key cases](cert-key-cases.json) check the identifier and key read from the selected certificate, [credential-info cases](credential-info-cases.json) check how the client selects that certificate, [private-key cases](private-key-cases.json) check that an imported private key is the certified key, [validity cases](validity-cases.json) check the certificate validity period before signing, [signHash result cases](signhash-result-cases.json) check the returned signature against the held key and document, [chain cases](chain-cases.json) check that a chain-mode certificate array is a consistent issuance chain, [key identifier cases](key-identifier-cases.json) compare its authority and subject key identifiers, [chain validity cases](chain-validity-cases.json) check its CA elements at a given time, and [extended key usage cases](eku-cases.json) check the purposes of the selected certificate. [Changes](CHANGES.md) lists what changed for consumers.

This repository can be reviewed and used on its own, with its own contract, vectors and sources. The CertConcord framework selects this work through a pinned dependency and adds its own integration policy.

Run with Node.js 24.15 or later, whose built-in ML-DSA verification and SHAKE256 the external μ check uses:

    npm run check

Original text is licensed under [CC BY 4.0](LICENSES/CC-BY-4.0.txt), software under [Apache-2.0](LICENSE), and original synthetic vectors under [CC0](LICENSES/CC0-1.0.txt). The external μ cases and the post-quantum claim cases contain upstream test data: ACVP material under the [NIST software notice](LICENSES/NIST-Software.txt) and Wycheproof material under [Apache-2.0](LICENSE). The certified-key cases contain RFC 9881 code components under the [Revised BSD License](LICENSES/BSD-3-Clause-IETF.txt). Other upstream material is referenced under its own terms. See [NOTICE](NOTICE) and [contributions](CONTRIBUTING.md).
