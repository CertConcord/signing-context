import assert from 'node:assert/strict';
import {selectedKeyEvidencePermits, supportedSigningTuple} from './algorithm.mjs';
import {certifiedKey} from './certkey.mjs';
import {checkChain} from './chain.mjs';
import {members, tlv} from './der.mjs';
import {bindPrivateKey} from './privkey.mjs';
import {checkPushedAuthorizationRequest} from './pushed.mjs';
import {checkServerSupport} from './serversupport.mjs';
import {acceptResult} from './signresult.mjs';

// Replays element-bound-cases.json: an element that ends after its parent, an element or a value that is not there, and inputs that
// break two rules, so that the result shows which one comes first. Each case is replayed next to its unchanged input. An edit has a path
// as in parser-form-cases.json and one action on the element there: content replaces its content, replace puts octets in its place, and
// remove leaves it out. Every enclosing length is written again, but not a length inside the octets of replace.
const hex = s => Buffer.from(s, 'hex');
const wrap = (tag, body) => {
  const n = body.length, length = n < 0x80 ? [n] : n < 0x100 ? [0x81, n] : [0x82, n >> 8, n & 0xff];
  return Buffer.concat([Buffer.from([tag, ...length]), body]);
};
const actions = {content: (tag, value) => wrap(tag, hex(value)), replace: (tag, value) => hex(value), remove: () => Buffer.alloc(0)};

function edited(der, [step, ...path], {action, value}) {
  const node = tlv(der, 0, der.length), body = der.subarray(node.start, node.end);
  assert.equal(node.next, der.length);
  if (step === undefined) return actions[action](node.tag, value);
  if (step === 'w') return wrap(node.tag, edited(body, path, {action, value}));
  const parts = members(der, node).map(x => der.subarray(x.off, x.end));
  assert(step < parts.length, 'path');
  parts[step] = edited(parts[step], path, {action, value});
  return wrap(node.tag, Buffer.concat(parts));
}

export function replayElementBoundCases(doc, corpora) {
  const {'cert-key': certKeyDoc, eku, chain, 'private-key': keyDoc, 'signhash-result': resultDoc, 'pushed-request': pushedDoc,
    'server-support': supportDoc, '': mainDoc} = corpora;
  const bytes = s => Buffer.from(s, 'base64'), text = b => b.toString('base64');
  const find = (d, id) => {const c = d.cases.find(x => x.id === id); assert(c, id); return structuredClone(c);};
  const certificates = {...eku.certificates, ...chain.certificates, ...certKeyDoc.certificates}, certificate = id => bytes(certificates[id].der);
  const c3 = certificate('rfc9881-c3-ml-dsa-44'), algo = '2.16.840.1.101.3.4.3.17';
  const chained = first => der => checkChain({certificates: 'chain'}, {key: {status: 'enabled', algo: [algo]},
    cert: {certificates: [text(certificate(first)), text(der)]}}).result;
  const from = find(resultDoc, 'accepted-ml-dsa-44'), {held} = from;
  held.response.cert.certificates = held.response.cert.certificates.map(x => certKeyDoc.certificates[x.certificate].der);
  const {parameters, sentAt, reply, query, authorizeSentAt} = pushedDoc.default;
  const support = supportDoc.exchanges.find(x => x.id === 'direct-supported');
  const mu = find(mainDoc, 'ml-dsa-44-external-mu-completes'), {hashAlgorithmOID, ...request} = mainDoc.baseRequest;
  assert(mu.omitHashAlgorithmOID && typeof hashAlgorithmOID === 'string');
  const candidate = {...request, ...mu.steps[0].requestPatch}, evidence = {...mainDoc.baseSelectedKeyEvidence, ...mu.selectedKeyPatch};

  // Checks of a certificate or a private key: the input that edits change, and the check.
  const encoded = {
    certificate: [certificate, der => certifiedKey(der).result],
    'private-key': [id => bytes(keyDoc.keys[id].der), der => bindPrivateKey(der, c3).result],
    chain: [certificate, chained('ee-by-ca1')],
    // One bit of the signature of the end entity is changed here, so without the edit only the signature is wrong.
    'chain-first-signature-flipped': [certificate, chained('ee-by-ca1-signature-bit-flipped')]
  };
  // Checks of other values: the case gives the members that change.
  const valued = {
    'pushed-query': x => checkPushedAuthorizationRequest({parameters, sentAt}, x.reply, x.query, authorizeSentAt).result,
    'server-support': x => checkServerSupport(x.info, x.parameters).result,
    result: x => acceptResult(held, x.signRequest, from.signResponse).result,
    tuple: x => supportedSigningTuple({hashes: x.hashes, signAlgo: algo}, {}),
    evidence: x => selectedKeyEvidencePermits(candidate, x.evidence, mainDoc.baseSelection)
  };
  const unchanged = {'pushed-query': {reply, query}, 'server-support': {info: support.info, parameters: supportDoc.parameters[support.form]},
    result: {signRequest: from.signRequest}, tuple: {hashes: from.signRequest.hashes}, evidence: {evidence}};

  const ids = new Set(), used = new Set();
  for (const c of doc.cases) {
    assert(!ids.has(c.id) && Object.hasOwn(encoded, c.check) !== Object.hasOwn(valued, c.check), c.id);
    ids.add(c.id);
    used.add(c.check);
    // Any error of a check fails the case, also one of a kind that the check throws itself.
    const result = run => {try {return run();} catch (e) {throw new Error(e.message.split('\n')[0] + ' ' + c.id, {cause: e});}};
    if (Object.hasOwn(valued, c.check)) {
      const input = structuredClone(unchanged[c.check]);
      assert.equal(result(() => valued[c.check](input)), c.passes, c.id + ' without the change');
      assert(Object.keys(c.change).length > 0 && Object.keys(c.change).every(k => Object.hasOwn(input, k)), c.id);
      assert.equal(result(() => valued[c.check]({...input, ...c.change})), c.expect, c.id);
      continue;
    }
    const [read, check] = encoded[c.check], base = read(c.base);
    assert.equal(result(() => check(base)), c.passes, c.id + ' without the change');
    const der = c.edits.reduce((x, e) => edited(x, e.path, e), base);
    assert(!der.equals(base) && text(der) === c.der, c.id + ' is not its base with these edits');
    assert.equal(result(() => check(der)), c.expect, c.id);
  }
  assert.deepEqual([...used].sort(), Object.keys({...encoded, ...valued}).sort(), 'every check is used');
  return ids.size;
}
