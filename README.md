# Protected Signing Operation Context

Focused interface requirements for binding an authorized key and exact signing input, declaring enforcement capabilities, and reconciling a lost result in experimental signing APIs.

**Draft 01, a working proposal.** The edition advances only when the CertConcord framework selects a new revision of this component, not with each pull request.

[Draft](draft.md) defines the technical scope and limits. [Sources](sources.json) pins the upstream documents. [Cases](cases.json) contains replayable positive and negative synthetic vectors, [host cases](host-cases.json) replay the host mapping, [origin cases](origin-cases.json) replay a proposed same-client browser origin gate, [remote cases](remote-cases.json) replay a proposed remote-key execution boundary, [external μ cases](mu-cases.json) check measured ML-DSA external μ inputs and signatures, and [post-quantum claim cases](pq-claim-cases.json) check when a returned result may be called post-quantum. [Changes](CHANGES.md) lists what changed for consumers.

This repository can be reviewed and used on its own, with its own contract, vectors and sources. The CertConcord framework selects this work through a pinned dependency and adds its own integration policy.

Run with Node.js 24.15 or later, whose built-in ML-DSA verification and SHAKE256 the external μ check uses:

    npm run check

Original text is licensed under [CC BY 4.0](LICENSES/CC-BY-4.0.txt), software under [Apache-2.0](LICENSE), and original synthetic vectors under [CC0](LICENSES/CC0-1.0.txt). The external μ cases and the post-quantum claim cases contain upstream test data: ACVP material under the [NIST software notice](LICENSES/NIST-Software.txt) and Wycheproof material under [Apache-2.0](LICENSE). Other upstream material is referenced under its own terms. See [NOTICE](NOTICE) and [contributions](CONTRIBUTING.md).
