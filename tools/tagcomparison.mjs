import assert from 'node:assert/strict';
import {supportedSigningTuple} from './algorithm.mjs';
import {certifiedKey} from './certkey.mjs';
import {checkChain} from './chain.mjs';
import {members, tlv} from './der.mjs';
import {readAuthorizationAnswer, readTokenReply} from './oauthanswer.mjs';
import {checkOAuthAuthorizationRequest} from './oauthrequest.mjs';
import {bindPrivateKey} from './privkey.mjs';
import {readRenewal} from './renewal.mjs';
import {checkServerSupport} from './serversupport.mjs';
import {acceptResult} from './signresult.mjs';
import {checkValidity} from './validity.mjs';

// Replays tag-comparison-cases.json: elements with tag 0, elements whose tag is below or above the one that a rule asks for, and other
// values on the two sides of an equality. Each case is replayed next to its unchanged input. An edit has a path as in
// parser-form-cases.json and one action on the element there: tag gives it another tag octet, content replaces its content, start puts
// octets in place of the first ones of its content, append adds octets to the end of its content, replace puts octets in its place, and
// remove leaves it out. Every enclosing length is written again, but not a length inside the octets of an edit.
const hex = s => Buffer.from(s, 'hex');
const wrap = (tag, body) => {
  const n = body.length, length = n < 0x80 ? [n] : n < 0x100 ? [0x81, n] : [0x82, n >> 8, n & 0xff];
  return Buffer.concat([Buffer.from([tag, ...length]), body]);
};
const actions = {
  tag: (tag, body, value) => wrap(hex(value)[0], body),
  content: (tag, body, value) => wrap(tag, hex(value)),
  start: (tag, body, value) => wrap(tag, Buffer.concat([hex(value), body.subarray(hex(value).length)])),
  append: (tag, body, value) => wrap(tag, Buffer.concat([body, hex(value)])),
  replace: (tag, body, value) => hex(value),
  remove: () => Buffer.alloc(0)
};

function edited(der, [step, ...path], {action, value}) {
  const node = tlv(der, 0, der.length), body = der.subarray(node.start, node.end);
  assert.equal(node.next, der.length);
  if (step === undefined) return actions[action](node.tag, body, value);
  if (step === 'w') return wrap(node.tag, edited(body, path, {action, value}));
  const parts = members(der, node).map(x => der.subarray(x.off, x.end));
  assert(step < parts.length, 'path');
  parts[step] = edited(parts[step], path, {action, value});
  return wrap(node.tag, Buffer.concat(parts));
}

export function replayTagComparisonCases(doc, corpora) {
  const {'cert-key': certKeyDoc, chain: chainDoc, 'private-key': keyDoc, 'signhash-result': resultDoc, 'oauth-answer': answerDoc,
    'oauth-authorization-request': requestDoc, renewal, 'server-support': supportDoc, validity: validityDoc, '': mainDoc} = corpora;
  const bytes = s => Buffer.from(s, 'base64'), text = b => b.toString('base64');
  const find = (list, id) => {const c = list.find(x => x.id === id); assert(c, id); return structuredClone(c);};
  const certificates = {...chainDoc.certificates, ...certKeyDoc.certificates}, certificate = id => bytes(certificates[id].der);
  const c3 = certificate('rfc9881-c3-ml-dsa-44'), algo = '2.16.840.1.101.3.4.3.17', key = {status: 'enabled', algo: [algo]};
  const {held, ...from} = find(resultDoc.cases, 'accepted-ml-dsa-44');
  held.response.cert.certificates = held.response.cert.certificates.map(x => certKeyDoc.certificates[x.certificate].der);
  const inside = find(validityDoc.cases, 'inside-period'), answered = find(answerDoc.cases, 'answer-code'), replied = find(answerDoc.cases, 'reply');
  const asked = find(requestDoc.cases, 'parameters'), renewed = find(renewal.exchangeCases, 'reply');
  const support = find(supportDoc.exchanges, 'direct-supported'), {server} = find(supportDoc.exchanges, 'direct-named-entry');
  const policy = {...mainDoc.baseAlgorithmPolicy, stateTime: mainDoc.baseAlgorithmPolicy.rsaExceptionDeadline - 1};
  const digest = text(Buffer.alloc(32, 1));

  // Checks of a certificate or a private key: the input that edits change, and the check.
  const encoded = {
    certificate: [certificate, der => certifiedKey(der).result],
    'private-key': [id => bytes(keyDoc.keys[id].der), der => bindPrivateKey(der, c3).result],
    chain: [certificate, der => checkChain({certificates: 'chain'}, {key, cert: {certificates: [text(certificate('ee-by-ca1')), text(der)]}}).result],
    validity: [certificate, der => checkValidity({certificates: 'single'}, {key, cert: {certificates: [text(der)]}}, inside.now).result]
  };
  // Checks of other values: the unchanged input, of which the case gives the members that change, and the check.
  const valued = {
    answer: [{answer: answered.answer}, x => readAuthorizationAnswer(answered.parameters, x.answer).result],
    'token-reply': [{reply: replied.reply}, x => readTokenReply(replied.held, x.reply).result],
    'oauth-request': [{parameters: asked.parameters}, x => checkOAuthAuthorizationRequest({...held.response, auth: asked.auth}, asked.signRequest, x.parameters).result],
    'renewal-reply': [{reply: renewed.reply}, x => readRenewal(renewal.authorization, renewal.signRequest, {request: renewal.request, sentAt: renewal.sentAt}, x.reply).result],
    'server-support': [{info: support.info}, x => checkServerSupport(x.info, supportDoc.parameters.details, server).result],
    result: [{signResponse: from.signResponse}, x => acceptResult(held, from.signRequest, x.signResponse).result],
    tuple: [{hashes: from.signRequest.hashes}, x => supportedSigningTuple({hashes: x.hashes, signAlgo: algo}, {})],
    'rsa-tuple': [{hashes: [digest]}, x => supportedSigningTuple({hashes: x.hashes, signAlgo: '1.2.840.113549.1.1.1', hashAlgorithmOID: '2.16.840.1.101.3.4.2.1'}, policy)]
  };

  const ids = new Set(), used = new Set();
  for (const c of doc.cases) {
    assert(!ids.has(c.id) && Object.hasOwn(encoded, c.check) !== Object.hasOwn(valued, c.check), c.id);
    ids.add(c.id);
    used.add(c.check);
    // Any error of a check fails the case, also one of a kind that the check throws itself.
    const result = run => {try {return run();} catch (e) {throw new Error(e.message.split('\n')[0] + ' ' + c.id, {cause: e});}};
    if (Object.hasOwn(valued, c.check)) {
      const [input, check] = valued[c.check];
      assert.equal(result(() => check(structuredClone(input))), c.passes, c.id + ' without the change');
      assert(Object.keys(c.change).length > 0 && Object.keys(c.change).every(k => Object.hasOwn(input, k)), c.id);
      assert.equal(result(() => check(structuredClone({...input, ...c.change}))), c.expect, c.id);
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
