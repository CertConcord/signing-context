import assert from 'node:assert/strict';
import {certifiedKey} from './certkey.mjs';
import {externalMu, parameterSets, verifyPure} from './mu.mjs';
import {checkValidity} from './validity.mjs';

// The client accepts the bytes of a completed one-hash signatures/signHash result (CSC API 2.2.0 section 11.13) only
// against what it held when it submitted the request: the credentials/info response it selected from, the trusted time
// of its validity check before submission, and the document bytes. A credentials/info response read later replaces none
// of them, and a signature that arrives after notAfter is not refused by this check. The checks run in this order:
//   1. held state   selection, certified key and validity before submission (checkValidity); results pass through.
//   2. request      hashes is one entry equal to the external μ of the held document under the selected key with the
//                   empty context (RFC 9881 Appendix D).
//   3. response     an outcomeState response has no signatures and stays under the draft's outcome rules; otherwise
//                   signatures is present, an array, exactly one element and a string.
//   4. encoding     the string length and padding are those of standard base64 for the signature size, checked
//                   before decoding; then the string is canonical (no other characters, no nonzero unused bits).
//   5. signature    pure ML-DSA verification of the held document under the selected key, which is Signμ over μ.
// A refused or missing result does not show that the service did not sign: the authorization can be spent, and the
// client follows the draft's lookup and retry rules instead of sending a new signing request because of the refusal.
// Acceptance covers the returned bytes only; it does not show sole control, consent or the time of the signature.
// Padded standard base64 of n bytes: 4 * ceil(n / 3) characters ending in exactly (3 - n % 3) % 3 padding characters.
const shaped = (s, n) => {
  const pad = (3 - n % 3) % 3, body = s.length - pad;
  return s.length === 4 * Math.ceil(n / 3) && !s.slice(0, body).includes('=') && s.slice(body) === '='.repeat(pad);
};
const canonical = s => Buffer.from(s, 'base64').toString('base64') === s;

// latest is a credentials/info response read after submission and arrivedAt the time the result arrived. Both are
// accepted as arguments and never used: the held response and the time of the check before submission decide.
// held.settings holds the client settings of that check (the permitted purposes), never a value from the service.
export function acceptResult(held, signRequest, signResponse, latest, arrivedAt) {
  const v = checkValidity(held.request, held.response, held.now, held.settings);
  if (v.result !== 'valid') return {result: v.result};
  const set = parameterSets.get(v.algo);
  const document = Buffer.from(held.document, 'base64');
  const mu = externalMu(v.publicKey, document, Buffer.alloc(0));
  const hashes = signRequest?.hashes;
  if (!Array.isArray(hashes) || hashes.length !== 1 || hashes[0] !== mu.toString('base64')) return {result: 'request-hash-mismatch'};
  if (signResponse === null || typeof signResponse !== 'object' || Array.isArray(signResponse)) return {result: 'signatures-missing'};
  if (Object.hasOwn(signResponse, 'outcomeState')) return {result: 'outcome-state'};
  if (!Object.hasOwn(signResponse, 'signatures') || signResponse.signatures === null) return {result: 'signatures-missing'};
  const list = signResponse.signatures;
  if (!Array.isArray(list)) return {result: 'signatures-not-array'};
  if (list.length !== 1) return {result: 'signatures-count'};
  const s = list[0];
  if (typeof s !== 'string') return {result: 'signature-not-string'};
  if (!shaped(s, set.signature)) return {result: 'signature-encoding'};
  if (!canonical(s)) return {result: 'signature-encoding'};
  const signature = Buffer.from(s, 'base64');
  if (!verifyPure(set, v.publicKey, document, signature)) return {result: 'signature-invalid'};
  return {result: 'accepted', algo: v.algo, signature};
}

const results = ['accepted', 'request-hash-mismatch', 'outcome-state', 'signatures-missing', 'signatures-not-array',
  'signatures-count', 'signature-not-string', 'signature-encoding', 'signature-invalid'];

// Certificates are named by id from cert-key-cases.json. The signatures were made once with the public RFC 9881 test
// keys of private-key-cases.json, or copied from a named mu-cases.json case; they prove nothing about a real signer.
export function replaySignResultCases(doc, certKeyDoc, muDoc) {
  const resolve = info => {
    const r = structuredClone(info);
    if (r?.cert?.certificates) r.cert.certificates = r.cert.certificates.map(x => certKeyDoc.certificates[x.certificate].der);
    return r;
  };
  const ids = new Set();
  for (const c of doc.cases) {
    assert(!ids.has(c.id) && c.actor === 'client', c.id);
    ids.add(c.id);
    const held = {...c.held, response: resolve(c.held.response)};
    if (c.provenance) {
      // A signature made with another ML-DSA key over the same document bytes verifies under that key.
      const m = muDoc.cases.find(x => x.id === c.provenance.muCase);
      assert(m && m.message === c.held.document && m.signature === c.signResponse.signatures[0], c.id);
      assert(verifyPure(parameterSets.get(m.signAlgo), Buffer.from(muDoc.keys[m.key].publicKey, 'base64'),
        Buffer.from(m.message, 'base64'), Buffer.from(m.signature, 'base64')), c.id);
    }
    if (c.signer) {
      // The certificate whose RFC 9881 test key made the signature, and the context it used.
      const v = certifiedKey(Buffer.from(certKeyDoc.certificates[c.signer.certificate].der, 'base64'));
      assert.equal(v.result, 'certified', c.id);
      assert(verifyPure(parameterSets.get(v.algo), v.publicKey, Buffer.from(c.signer.message, 'base64'),
        Buffer.from(c.signer.signature, 'base64'), Buffer.from(c.signer.context, 'base64')), c.id);
    }
    if (c.arrivedAt !== undefined) {
      // The result arrives after notAfter of the held certificate; the check before submission was inside the period.
      const v = checkValidity(held.request, held.response, held.now);
      assert(v.result === 'valid' && held.now <= v.notAfter && c.arrivedAt > v.notAfter, c.id);
    }
    const latest = c.later ? resolve(c.later) : undefined;
    assert.equal(acceptResult(held, c.signRequest, c.signResponse, latest, c.arrivedAt).result, c.expect, c.id);
  }
  for (const r of results) assert(doc.cases.some(c => c.expect === r), r);
  assert(doc.cases.some(c => !results.includes(c.expect)), 'pass-through');
  return doc.cases.length;
}
