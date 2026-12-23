import assert from 'node:assert/strict';
import {certifiedKey, verifierOutcome} from './certkey.mjs';
import {selectCertificate} from './credinfo.mjs';
import {checkValidity} from './validity.mjs';
import {checkChainValidity} from './chain.mjs';
import {acceptResult} from './signresult.mjs';
import {bindPrivateKey} from './privkey.mjs';

// Extended key usage vectors. Each case runs one of the checks that read the certified key, with the client or
// verifier settings of the case: certifiedKey (client), selectCertificate (credential), checkValidity (validity),
// checkChainValidity (chain), acceptResult (signhash, stopped at the request hash), bindPrivateKey (private-key) and
// verifierOutcome (verifier). The certificates are self-signed and were made once with the public RFC 9881 test key.
const ML_DSA_44 = '2.16.840.1.101.3.4.3.17';
const NOW = 1767225600; // 2026-01-01T00:00:00Z, inside the C.3 validity period
const results = ['certified', 'malformed-der', 'repeated-extended-key-usage', 'eku-not-document-signing',
  'key-usage-forbidden'];
const purposes = ['unrestricted', 'documentSigning', 'permitted', 'anyExtendedKeyUsage', 'emailProtection', 'codeSigning'];

export function replayEkuCases(doc, privateKeyDoc) {
  const response = der => ({key: {status: 'enabled', algo: [ML_DSA_44]}, cert: {certificates: [der]}});
  const seed = Buffer.from(privateKeyDoc.keys['rfc9881-c1-ml-dsa-44-seed'].der, 'base64');
  const ids = new Set();
  for (const c of doc.cases) {
    assert(!ids.has(c.id), c.id);
    ids.add(c.id);
    const b64 = doc.certificates[c.certificate.variant].der;
    const der = Buffer.from(b64, 'base64');
    const settings = c.settings ?? {};
    let got;
    if (c.actor === 'client') got = certifiedKey(der, settings);
    else if (c.actor === 'credential') got = selectCertificate({certificates: 'single'}, response(b64), settings);
    else if (c.actor === 'validity') got = checkValidity({certificates: 'single'}, response(b64), NOW, settings);
    else if (c.actor === 'chain') got = checkChainValidity({certificates: 'chain'}, response(b64), NOW, settings);
    else if (c.actor === 'signhash') {
      const held = {request: {certificates: 'single'}, response: response(b64), now: NOW, document: 'AA==', settings};
      got = acceptResult(held, {hashes: []}, {signatures: []});
    } else if (c.actor === 'private-key') got = bindPrivateKey(seed, der, settings);
    else {
      assert.equal(c.actor, 'verifier', c.id);
      got = {result: verifierOutcome({id: c.id, certificate: b64, reportedAlgo: ML_DSA_44}, settings)};
    }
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
