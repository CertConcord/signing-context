import assert from 'node:assert/strict';
import {certifiedKey} from './certkey.mjs';
import {members, tlv} from './der.mjs';
import {parameterSets} from './mu.mjs';
import {pqClaim} from './pqclaim.mjs';
import {bindPrivateKey} from './privkey.mjs';

// Replays parser-form-cases.json. Each case changes named places of a certificate, a private key or a claim that passes without the
// change, so its result comes from that change. An edit has a path, whose numbers count the elements of a constructed element from
// 0 and whose "w" enters the DER inside an OCTET STRING, and one action on the element there: tag gives it another tag octet, append
// and prepend put octets at the end or start of its content, content replaces the content, and drop leaves out its last content octet.
// remove leaves the element out. Every enclosing length is written again.
const wrap = (tag, body) => {
  const n = body.length, length = n < 0x80 ? [n] : n < 0x100 ? [0x81, n] : [0x82, n >> 8, n & 0xff];
  return Buffer.concat([Buffer.from([tag, ...length]), body]);
};
const hex = s => Buffer.from(s, 'hex');
const actions = {
  tag: (tag, body, value) => wrap(hex(value)[0], body),
  append: (tag, body, value) => wrap(tag, Buffer.concat([body, hex(value)])),
  prepend: (tag, body, value) => wrap(tag, Buffer.concat([hex(value), body])),
  content: (tag, body, value) => wrap(tag, hex(value)),
  drop: (tag, body) => wrap(tag, body.subarray(0, -1)),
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

export function replayParserFormCases(doc, certKeyDoc, ekuDoc, keyDoc, claimDoc) {
  const ids = new Set(), bytes = s => Buffer.from(s, 'base64');
  const certificate = id => bytes((certKeyDoc.certificates[id] ?? ekuDoc.certificates[id]).der);
  const add = c => {
    assert(!ids.has(c.id), c.id);
    ids.add(c.id);
  };
  const changed = (c, base, stored) => {
    const der = c.edits.reduce((x, e) => edited(x, e.path, e), base);
    assert(!der.equals(base) && der.toString('base64') === stored, c.id + ' is not its base with these edits');
    return der;
  };
  // Names the case when a check throws.
  const named = (id, run) => {try {return run();} catch (e) {throw new Error(e.message.split('\n')[0] + ' ' + id, {cause: e});}};
  for (const c of doc.certificates) {
    add(c);
    const base = certificate(c.base);
    assert.equal(certifiedKey(base).result, 'certified', c.id + ' without the change');
    const der = changed(c, base, c.certificate);
    assert.equal(named(c.id, () => certifiedKey(der)).result, c.expect, c.id);
  }
  for (const c of doc.keys) {
    add(c);
    const base = bytes(keyDoc.cases.find(x => x.id === c.base).key), cert = certificate(c.for);
    assert.equal(bindPrivateKey(base, cert).result, 'bound', c.id + ' without the change');
    const der = changed(c, base, c.key);
    assert.equal(named(c.id, () => bindPrivateKey(der, cert)).result, c.expect, c.id);
  }
  // A claim with one octet added at the end of one member. Its bytes are those of the case that it names.
  for (const c of doc.claims) {
    add(c);
    const base = claimDoc.cases.find(x => x.id === c.base);
    assert.equal(pqClaim(base), 'claim-allowed', c.id + ' without the change');
    const value = Buffer.concat([bytes(base[c.member]), hex(c.append)]);
    assert.equal(named(c.id, () => pqClaim({...base, [c.member]: value.toString('base64')})), c.expect, c.id);
  }
  assert.equal(new Set(doc.claims.map(c => claimDoc.cases.find(x => x.id === c.base).certifiedAlgo)).size, parameterSets.size, 'parameter sets');
  return ids.size;
}
