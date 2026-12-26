import assert from 'node:assert/strict';
import {checkChain, checkChainValidity} from './chain.mjs';

// Replays issuer-key-usage-cases.json: arrays with an ML-DSA or pure SLH-DSA issuer whose keyUsage has a bit that RFC 9881 section 5
// or RFC 9909 section 6 forbids, the same arrays without it, and the place of this rule in the order of a pair. An element is a
// certificate of this corpus or, by file name, of an earlier one.
const request = {certificates: 'chain'}, key = {status: 'enabled', algo: ['2.16.840.1.101.3.4.3.17']};
const checks = {
  chain: response => checkChain(request, response),
  'chain-validity': (response, now) => checkChainValidity(request, response, now)
};
const places = ['ml-dsa-intermediate', 'ml-dsa-root', 'slh-dsa-intermediate', 'slh-dsa-root'];
const forbidden = ['key-encipherment', 'data-encipherment', 'key-agreement', 'encipher-only', 'decipher-only'];
const accepted = ['cert-sign-crl-sign', 'no-key-usage', 'all-permitted-bits', 'cert-sign-only'];

export function replayIssuerKeyUsageCases(doc, files) {
  const results = new Map(), used = new Set();
  for (const c of doc.cases) {
    assert(!results.has(c.id) && Object.hasOwn(checks, c.check), c.id);
    results.set(c.id, c.expect);
    const list = c.chain.map(r => {
      if (r.corpus === undefined) used.add(r.certificate);
      return (r.corpus === undefined ? doc : files[r.corpus]).certificates[r.certificate].der;
    });
    assert.equal(checks[c.check]({key, cert: {certificates: list}}, c.now).result, c.expect, c.id);
  }
  // Each bit and each accepted form, for both algorithms, in an intermediate and in the root.
  for (const p of places) {
    for (const b of forbidden) assert.equal(results.get(`${p}-${b}`), 'chain-issuer-key-usage', `${p}-${b}`);
    for (const a of accepted) assert.equal(results.get(`${p}-${a}`), 'chain-consistent', `${p}-${a}`);
  }
  assert.deepEqual([...used].sort(), Object.keys(doc.certificates).sort(), 'every certificate is used');
  return results.size;
}
