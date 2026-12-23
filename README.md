# Protected Signing Operation Context

Focused interface requirements for binding an authorized key and exact signing input, declaring enforcement capabilities, and reconciling a lost result in experimental signing APIs.

**Draft 00, a working proposal.** The edition advances only when the CertConcord framework selects a new revision of this component, not with each pull request.

[Draft](draft.md) defines the technical scope and limits. [Sources](sources.json) pins the upstream documents. [Cases](cases.json) contains replayable positive and negative synthetic vectors, [host cases](host-cases.json) replay the host mapping, [origin cases](origin-cases.json) replay a proposed same-client browser origin gate, and [remote cases](remote-cases.json) replay a proposed remote-key execution boundary.

This repository can be reviewed and used on its own, with its own contract, vectors and sources. The CertConcord framework selects this work through a pinned dependency and adds its own integration policy.

Run with Node.js 24.15 or later:

    npm run check

Original text is licensed under [CC BY 4.0](LICENSES/CC-BY-4.0.txt), software under [Apache-2.0](LICENSE), and original synthetic vectors under [CC0](LICENSES/CC0-1.0.txt). Upstream material is referenced under its own terms. See [NOTICE](NOTICE) and [contributions](CONTRIBUTING.md).
