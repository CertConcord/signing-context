import assert from 'node:assert/strict';
import {certifiedKey, verifierOutcome} from './certkey.mjs';
import {selectCertificate} from './credinfo.mjs';
import {checkValidity} from './validity.mjs';
import {checkChain, checkChainValidity} from './chain.mjs';
import {acceptResult} from './signresult.mjs';
import {bindPrivateKey} from './privkey.mjs';

// Runs one of the checks that read the certified key, with the client or verifier settings of a case: certifiedKey
// (client), selectCertificate (credential), checkValidity (validity), checkChainValidity (chain), checkChain over a
// whole array (chain-array), acceptResult (signhash, stopped at the request hash), bindPrivateKey (private-key) and
// verifierOutcome (verifier). The certificates of the corpora that use it were made once with public RFC 9881 test keys.
const ML_DSA_44 = '2.16.840.1.101.3.4.3.17';
const NOW = 1767225600; // 2026-01-01T00:00:00Z, inside the C.3 validity period
export function runActor(actor, list, settings, privateKeyDoc, id) {
  const response = {key: {status: 'enabled', algo: [ML_DSA_44]}, cert: {certificates: list}};
  const b64 = list[0], der = Buffer.from(b64, 'base64');
  if (actor === 'client') return certifiedKey(der, settings);
  if (actor === 'credential') return selectCertificate({certificates: 'single'}, response, settings);
  if (actor === 'validity') return checkValidity({certificates: 'single'}, response, NOW, settings);
  if (actor === 'chain') return checkChainValidity({certificates: 'chain'}, response, NOW, settings);
  if (actor === 'chain-array') return checkChain({certificates: 'chain'}, response, settings);
  if (actor === 'signhash') {
    const held = {request: {certificates: 'single'}, response, now: NOW, document: 'AA==', settings};
    return acceptResult(held, {hashes: []}, {signatures: []});
  }
  if (actor === 'private-key') {
    const seed = Buffer.from(privateKeyDoc.keys['rfc9881-c1-ml-dsa-44-seed'].der, 'base64');
    return bindPrivateKey(seed, der, settings);
  }
  assert.equal(actor, 'verifier', id);
  return {result: verifierOutcome({id, certificate: b64, reportedAlgo: ML_DSA_44}, settings)};
}

const results = ['certified', 'malformed-der', 'repeated-extended-key-usage', 'eku-not-document-signing',
  'key-usage-forbidden'];
const purposes = ['unrestricted', 'documentSigning', 'permitted', 'anyExtendedKeyUsage', 'emailProtection', 'codeSigning'];

export function replayEkuCases(doc, privateKeyDoc) {
  const ids = new Set();
  for (const c of doc.cases) {
    assert(!ids.has(c.id), c.id);
    ids.add(c.id);
    const got = runActor(c.actor, [doc.certificates[c.certificate.variant].der], c.settings ?? {}, privateKeyDoc, c.id);
    assert.equal(got.result, c.expect, c.id);
    if (c.purpose !== undefined) assert.equal(got.purpose, c.purpose, c.id);
    if (c.actor === 'client') assert.equal(c.purpose !== undefined, c.expect === 'certified', c.id);
  }
  const client = doc.cases.filter(c => c.actor === 'client');
  for (const r of results) assert(client.some(c => c.expect === r), r);
  for (const p of purposes) assert(client.some(c => c.purpose === p), p);
  for (const a of ['credential', 'validity', 'chain', 'signhash', 'private-key', 'verifier']) {
    assert(doc.cases.some(c => c.actor === a && c.expect === 'eku-not-document-signing'), a);
    assert(doc.cases.some(c => c.actor === a && c.expect !== 'eku-not-document-signing'), a);
  }
  return doc.cases.length;
}

const criticalResults = ['certified', 'malformed-der', 'repeated-extension', 'unsupported-critical-extension',
  'key-usage-forbidden', 'repeated-key-usage', 'key-usage-missing'];

// Critical extension and keyUsage named bit vectors. Elements name variants of the corpus.
export function replayCriticalExtensionCases(doc, privateKeyDoc) {
  const ids = new Set();
  for (const c of doc.cases) {
    assert(!ids.has(c.id), c.id);
    ids.add(c.id);
    const list = c.certificates.map(r => doc.certificates[r.variant].der);
    assert(c.actor === 'chain-array' || list.length === 1, c.id);
    assert.equal(runActor(c.actor, list, {}, privateKeyDoc, c.id).result, c.expect, c.id);
  }
  for (const r of criticalResults) assert(doc.cases.some(c => c.actor === 'client' && c.expect === r), r);
  for (const a of ['credential', 'validity', 'chain', 'signhash', 'private-key', 'verifier']) {
    assert(doc.cases.some(c => c.actor === a && c.expect === 'unsupported-critical-extension'), a);
    assert(doc.cases.some(c => c.actor === a && c.expect !== 'unsupported-critical-extension'), a);
  }
  assert(doc.cases.some(c => c.actor === 'chain-array' && c.expect === 'chain-malformed'), 'chain-array');
  return doc.cases.length;
}

const walkRules = ['length', 'integer', 'primitive', 'set-order'];

// Certificate DER walk vectors. Each rule is refused in the end entity and in the issuer, in single and in chain mode.
export function replayDerWalkCases(doc, privateKeyDoc) {
  const ids = new Set();
  for (const c of doc.cases) {
    assert(!ids.has(c.id), c.id);
    ids.add(c.id);
    const list = c.certificates.map(r => doc.certificates[r.variant].der);
    const got = c.serialNumber === undefined ? runActor(c.actor, list, {}, privateKeyDoc, c.id)
      : selectCertificate({certificates: 'single', certInfo: true},
        {key: {status: 'enabled', algo: [ML_DSA_44]}, cert: {certificates: list, serialNumber: c.serialNumber}});
    assert.equal(got.result, c.expect, c.id);
  }
  for (const r of walkRules) {
    // The certified key of the first element is read before the chain, so its fault is malformed-der there too.
    for (const [actor, p, expect] of [['client', 'ee-', 'malformed-der'], ['client', 'ca1-', 'malformed-der'],
      ['chain-array', 'ee-', 'malformed-der'], ['chain-array', 'ca1-', 'chain-malformed']]) {
      assert(doc.cases.some(c => c.rule === r && c.actor === actor && c.expect === expect && c.id.startsWith(p)), r + actor + p);
    }
  }
  assert(doc.cases.some(c => c.rule === 'time-form' && c.actor === 'chain-array' && c.expect === 'chain-consistent'), 'time-form');
  assert(doc.cases.some(c => c.rule === 'extension-value' && c.actor === 'client' && c.expect === 'malformed-der'), 'extension-value');
  assert(doc.cases.some(c => c.rule === 'depth' && c.actor === 'client' && c.expect === 'malformed-der'), 'depth');
  for (const e of ['selected', 'serial-number-mismatch']) assert(doc.cases.some(c => c.rule === 'serial-value' && c.expect === e), e);
  assert(doc.cases.some(c => c.rule === 'depth' && c.actor === 'chain-array' && c.expect === 'chain-malformed'), 'depth');
  assert(doc.cases.some(c => c.rule === 'extension-value' && c.actor === 'chain-array' && c.expect === 'chain-consistent'), 'extension-value');
  assert(doc.cases.some(c => c.rule === 'time-form' && c.actor === 'validity' && c.expect === 'validity-malformed'), 'time-form');
  return doc.cases.length;
}

const nameRules = ['form', 'other-name', 'directory-name', 'registered-id', 'walk', 'empty'];
const nameFormRules = ['name', 'rdn', 'atv', 'type'];

// GeneralNames form vectors: each rule in a critical subjectAltName through the certified key and credential
// selection, beside its non-critical form; authorityCertIssuer in the selected certificate and in a chain issuer.
export function replayGeneralNamesCases(doc, privateKeyDoc) {
  const ids = new Set();
  for (const c of doc.cases) {
    assert(!ids.has(c.id), c.id);
    ids.add(c.id);
    const list = c.certificates.map(r => doc.certificates[r.variant].der);
    assert.equal(runActor(c.actor, list, {}, privateKeyDoc, c.id).result, c.expect, c.id);
  }
  for (const r of nameRules) {
    for (const [actor, expect] of [['client', 'malformed-der'], ['credential', 'malformed-der'], ['client', 'certified']]) {
      assert(doc.cases.some(c => c.rule === r && c.actor === actor && c.expect === expect), r + actor + expect);
    }
  }
  assert(doc.cases.filter(c => c.rule === 'not-checked' && c.expect === 'certified').length >= 5, 'not-checked');
  for (const p of ['aki-', 'ca1-aki-']) {
    assert(doc.cases.some(c => c.rule === 'aki' && c.id.startsWith(p) && c.expect === 'chain-malformed'), p);
    assert(doc.cases.some(c => c.rule === 'aki' && c.id.startsWith(p) && c.expect === 'chain-consistent'), p);
  }
  return doc.cases.length;
}

// Replays name-form-cases.json: the form of a Name in the issuer and subject of the end entity and of a chain
// issuer, and in a directoryName, beside the correct form.
export function replayNameFormCases(doc, privateKeyDoc) {
  const ids = new Set();
  for (const c of doc.cases) {
    assert(!ids.has(c.id), c.id);
    ids.add(c.id);
    const list = c.certificates.map(r => doc.certificates[r.variant].der);
    assert.equal(runActor(c.actor, list, {}, privateKeyDoc, c.id).result, c.expect, c.id);
  }
  for (const r of nameFormRules) {
    for (const [prefix, actor, expect] of [['subject-', 'client', 'malformed-der'], ['subject-', 'credential', 'malformed-der'],
      ['issuer-', 'client', 'malformed-der'], ['issuer-', 'chain-array', 'malformed-der'], ['ca1-issuer-', 'chain-array', 'chain-malformed'],
      ['san-directory-name-', 'client', 'malformed-der'], ['san-directory-name-', 'credential', 'malformed-der'],
      ['san-directory-name-', 'client', 'certified']]) {
      assert(doc.cases.some(c => c.rule === r && c.id.startsWith(prefix) && c.actor === actor && c.expect === expect), r + prefix + actor + expect);
    }
  }
  assert(doc.cases.filter(c => c.rule === 'not-checked' && c.expect === 'certified').length >= 8, 'not-checked');
  assert(doc.cases.some(c => c.rule === 'order' && c.expect === 'malformed-der'), 'order');
  return doc.cases.length;
}

// Replays tbs-structure-cases.json: the version, unique identifiers and extensions field of a TBSCertificate, in the
// end entity and in a chain issuer.
export function replayTbsStructureCases(doc, privateKeyDoc) {
  const ids = new Set();
  for (const c of doc.cases) {
    assert(!ids.has(c.id), c.id);
    ids.add(c.id);
    const list = c.certificates.map(r => doc.certificates[r.variant].der);
    assert.equal(runActor(c.actor, list, {}, privateKeyDoc, c.id).result, c.expect, c.id);
  }
  for (const r of ['fields', 'unique-id', 'version', 'version-fields', 'extensions']) {
    for (const [actor, expect] of [['client', 'malformed-der'], ['credential', 'malformed-der'], ['chain-array', 'chain-malformed']]) {
      assert(doc.cases.some(c => c.rule === r && c.actor === actor && c.expect === expect), r + actor + expect);
    }
  }
  assert(doc.cases.some(c => c.rule === 'order' && c.expect === 'malformed-der'), 'order');
  for (const [actor, expect] of [['client', 'certified'], ['credential', 'selected'], ['chain-array', 'chain-consistent']]) {
    assert(doc.cases.some(c => c.rule === 'correct' && c.actor === actor && c.expect === expect), actor + expect);
  }
  assert(doc.cases.filter(c => c.rule === 'not-checked' && c.expect === 'certified').length >= 4, 'not-checked');
  return doc.cases.length;
}

// Replays primitive-der-cases.json: the contents of the primitive elements of a certificate and its signature fields.
// Each extension identifier that is not DER stands beside the result of the correct identifier.
export function replayPrimitiveDerCases(doc, privateKeyDoc) {
  const ids = new Set();
  for (const c of doc.cases) {
    assert(!ids.has(c.id), c.id);
    ids.add(c.id);
    const list = c.certificates.map(r => doc.certificates[r.variant].der);
    assert.equal(runActor(c.actor, list, {}, privateKeyDoc, c.id).result, c.expect, c.id);
  }
  for (const r of ['extension-id', 'algorithm-id', 'name', 'boolean', 'null', 'signature-algorithm', 'signature-value']) {
    for (const [actor, expect] of [['client', 'malformed-der'], ['credential', 'malformed-der'], ['chain-array', 'chain-malformed']]) {
      assert(doc.cases.some(c => c.rule === r && c.actor === actor && c.expect === expect), r + actor + expect);
    }
  }
  for (const id of ['key-usage-id', 'eku-id', 'basic-constraints-id', 'second-key-usage-id', 'unknown-critical-id', 'unknown-id']) {
    for (const x of [id, id + '-correct', 'ca1-' + id + '-chain', 'ca1-' + id + '-correct-chain']) assert(ids.has(x), x);
  }
  for (const [actor, expect] of [['client', 'certified'], ['credential', 'selected'], ['chain-array', 'chain-malformed']]) {
    assert(doc.cases.some(c => c.rule === 'signature-unused-bit' && c.actor === actor && c.expect === expect), 'signature-unused-bit' + actor);
  }
  assert(doc.cases.filter(c => c.rule === 'not-checked' && c.expect === 'certified').length >= 4, 'not-checked');
  return doc.cases.length;
}

// Replays issuer-constraint-cases.json: extensions of an issuer that the chain check does not process, the byte
// comparison that decides whether an element is self-issued, and the second 60 in a CA validity period.
export function replayIssuerConstraintCases(doc, privateKeyDoc) {
  const ids = new Set();
  for (const c of doc.cases) {
    assert(!ids.has(c.id), c.id);
    ids.add(c.id);
    const list = c.certificates.map(r => doc.certificates[r.variant].der);
    const got = runActor(c.actor, list, {}, privateKeyDoc, c.id);
    assert.equal(got.result, c.expect, c.id);
    assert.equal(got.index, c.index, c.id);
  }
  for (const k of ['name-constraints', 'policy-constraints', 'inhibit-any-policy']) {
    for (const x of ['', '-critical', '-not-der', '-last-element', '-end-entity', '-end-entity-chain']) assert(ids.has(k + x), k + x);
  }
  for (const [rule, n] of [['order', 2], ['not-checked', 2], ['critical', 2], ['self-issued', 4], ['ca-second', 4]]) {
    assert.equal(doc.cases.filter(c => c.rule === rule).length, n, rule);
  }
  return doc.cases.length;
}
