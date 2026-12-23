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
