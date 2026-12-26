import assert from 'node:assert/strict';
import {checkChain, checkChainValidity} from './chain.mjs';
import {members, tlv} from './der.mjs';

// Replays slh-dsa-chain-cases.json: arrays with a CA whose key is pure SLH-DSA. A case names the elements of the array, which are
// certificates of this corpus or of chain-cases.json, and may give edits. The array without the edits is consistent, so the result
// comes from them. An edit has the index of an element, a path whose numbers count the members of a constructed element from 0, and
// one action on the element there: content replaces its content, start puts octets in place of the first ones of its content, append
// adds octets to the end of its content, drop leaves out its last content octet, last puts an octet in place of its last content
// octet, and flip changes the lowest bit of that octet. Every enclosing length is written again.
const hex = s => Buffer.from(s, 'hex'), join = (...l) => Buffer.concat(l);
const wrap = (tag, body) => {
  const n = body.length;
  const length = n < 0x80 ? [n] : n < 0x100 ? [0x81, n] : n < 0x10000 ? [0x82, n >> 8, n & 0xff] : [0x83, n >> 16, n >> 8 & 0xff, n & 0xff];
  return join(Buffer.from([tag, ...length]), body);
};
const actions = {
  content: (body, value) => hex(value),
  start: (body, value) => join(hex(value), body.subarray(hex(value).length)),
  append: (body, value) => join(body, hex(value)),
  drop: body => body.subarray(0, -1),
  last: (body, value) => join(body.subarray(0, -1), hex(value)),
  flip: body => join(body.subarray(0, -1), Buffer.from([body.at(-1) ^ 1]))
};

export function edited(der, [step, ...path], {action, value}) {
  const node = tlv(der, 0, der.length), body = der.subarray(node.start, node.end);
  assert.equal(node.next, der.length);
  if (step === undefined) return wrap(node.tag, actions[action](body, value));
  const parts = members(der, node).map(x => der.subarray(x.off, x.end));
  assert(step < parts.length, 'path');
  parts[step] = edited(parts[step], path, {action, value});
  return wrap(node.tag, join(...parts));
}

const request = {certificates: 'chain'}, key = {status: 'enabled', algo: ['2.16.840.1.101.3.4.3.17']};
// A runtime that cannot import an SLH-DSA key, like one that was built without it.
const withoutSlhDsa = {importKey() {throw new Error('unsupported');}};
const checks = {
  chain: response => checkChain(request, response),
  'chain-validity': (response, now) => checkChainValidity(request, response, now),
  'chain-without-slh-dsa': response => checkChain(request, response, withoutSlhDsa)
};

export function replaySlhDsaChainCases(doc, chainDoc) {
  const ids = new Set(), used = new Set(), named = new Set();
  const certificate = id => {
    if (Object.hasOwn(doc.certificates, id)) named.add(id);
    return Buffer.from((doc.certificates[id] ?? chainDoc.certificates[id]).der, 'base64');
  };
  const response = list => ({key, cert: {certificates: list.map(x => x.toString('base64'))}});
  for (const c of doc.cases) {
    assert(!ids.has(c.id) && Object.hasOwn(checks, c.check), c.id);
    ids.add(c.id);
    used.add(c.check);
    const list = c.chain.map(certificate);
    if (c.edits) {
      assert.equal(checkChain(request, response(list)).result, 'chain-consistent', c.id + ' without the edits');
      for (const e of c.edits) {
        const der = edited(list[e.element], e.path, e);
        assert(!der.equals(list[e.element]), c.id + ' has an edit that changes nothing');
        list[e.element] = der;
      }
    }
    // Any error of a check fails the case, also one of a kind that the check throws itself.
    let got;
    try {got = checks[c.check](response(list), c.now);} catch (e) {throw new Error(e.message.split('\n')[0] + ' ' + c.id, {cause: e});}
    assert.equal(got.result, c.expect, c.id);
    assert.equal(got.index, c.index, c.id);
  }
  assert.deepEqual([...used].sort(), Object.keys(checks).sort(), 'every check is used');
  assert.deepEqual([...named].sort(), Object.keys(doc.certificates).sort(), 'every certificate is used');
  return ids.size;
}
