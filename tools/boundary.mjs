import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readAuthorization} from './authorization.mjs';
import {certifiedKey} from './certkey.mjs';
import {checkChain, checkChainValidity} from './chain.mjs';
import {selectCertificate} from './credinfo.mjs';
import {members, tlv} from './der.mjs';
import {externalMu, parameterSets} from './mu.mjs';
import {checkPushedRequest} from './pushed.mjs';
import {acceptResult, checkSignRequest} from './signresult.mjs';
import {checkValidity} from './validity.mjs';

// Replays check-boundary-cases.json: values just inside and just outside a limit of a check, and inputs that break one condition
// where the check has several. Each case is replayed next to its unchanged input, which passes. An edit has a path as in
// parser-form-cases.json and one action on the element there: tag gives it another tag octet, content replaces its content, append puts
// octets at the end of its content, octets writes single octets of its content at the given places, counted from the end when negative,
// after puts octets behind the element, replace puts octets in its place, and remove leaves it out. Every enclosing length is
// written again, but not a length inside the octets of replace, which can be wrong on purpose.
const wrap = (tag, body) => {
  const n = body.length, length = n < 0x80 ? [n] : n < 0x100 ? [0x81, n] : [0x82, n >> 8, n & 0xff];
  return Buffer.concat([Buffer.from([tag, ...length]), body]);
};
const hex = s => Buffer.from(s, 'hex');
const actions = {
  tag: (tag, body, value) => wrap(hex(value)[0], body),
  content: (tag, body, value) => wrap(tag, hex(value)),
  append: (tag, body, value) => wrap(tag, Buffer.concat([body, hex(value)])),
  octets: (tag, body, value) => {
    const b = Buffer.from(body);
    for (const [at, octet] of Object.entries(value)) b.set(hex(octet), Number(at) < 0 ? b.length + Number(at) : Number(at));
    return wrap(tag, b);
  },
  after: (tag, body, value) => Buffer.concat([wrap(tag, body), hex(value)]),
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

export function replayCheckBoundaryCases(doc, certKeyDoc, chainDoc, resultDoc, pushedDoc) {
  const bytes = s => Buffer.from(s, 'base64'), text = b => b.toString('base64');
  const algo = '2.16.840.1.101.3.4.3.17', key = {status: 'enabled', algo: [algo]};
  const base = bytes(certKeyDoc.certificates['rfc9881-c3-ml-dsa-44'].der);
  const endEntity = bytes(chainDoc.certificates['ee-by-ca1'].der), issuer = bytes(chainDoc.certificates['ca1-by-root'].der);
  const single = (der, now, cert = {}) => checkValidity({certificates: 'single'}, {key, cert: {certificates: [text(der)], ...cert}}, now).result;
  const chain = (...list) => ({key, cert: {certificates: list.map(text)}});
  const chained = der => checkChain({certificates: 'chain'}, chain(endEntity, der)).result;
  const selected = cert => selectCertificate({certificates: 'single'}, {key, cert}).result;
  const refused = run => {
    try {
      run();
    } catch (e) {
      if (e.name === 'AssertionError') return 'assertion';
      throw e;
    }
    return 'no assertion';
  };

  // A request over the document of an accepted signature, with the held state that the case gives.
  const from = resultDoc.cases.find(c => c.id === 'accepted-ml-dsa-44'), held = structuredClone(from.held);
  held.response.cert.certificates = held.response.cert.certificates.map(x => certKeyDoc.certificates[x.certificate].der);
  const accepted = from.signResponse.signatures[0], request = {...from.signRequest, credentialID: 'credential-01'};
  const read = signatures => acceptResult(held, from.signRequest, {signatures}).result;
  const sent = change => checkSignRequest({...held, credentialID: change.credentialID ?? 'credential-01'}, {...request, ...change}).result;
  const authorized = reply => readAuthorization({method: 'credentials/authorize', sentAt: 1800000000}, reply).result;
  const {auth, signRequest, parameters} = pushedDoc.default, twice = [['client_secret', 'placeholder-1'], ['client_secret', 'placeholder-2']];
  const pushed = (change, more) => checkPushedRequest({...from.held.response, auth, ...(change.auth && {auth: change.auth})},
    Object.hasOwn(change, 'signRequest') ? change.signRequest : signRequest, [...parameters, ...more]).result;
  const shake = (...parts) => createHash('shake256', {outputLength: 64}).update(Buffer.concat(parts)).digest();

  // For each check: the certificate that edits change, the unchanged input with its result, and the case.
  const checks = {
    validity: [base, () => single(base, doc.now), 'valid', (c, der) => single(der, doc.now)],
    'validity-field': [null, () => single(base, doc.now, {validFrom: '20200203043210Z'}), 'valid', c => single(base, doc.now, c.cert)],
    certificate: [base, () => certifiedKey(base).result, 'certified', (c, der) => certifiedKey(der).result],
    settings: [null, () => certifiedKey(base, {permittedPurposes: ['2.999.1']}).result, 'certified',
      c => refused(() => certifiedKey(base, {permittedPurposes: c.permittedPurposes}))],
    chain: [issuer, () => chained(issuer), 'chain-consistent', (c, der) => chained(der)],
    'chain-single': [base, () => checkChain({certificates: 'chain'}, chain(base)).result, 'chain-consistent',
      (c, der) => checkChain({certificates: 'chain'}, chain(der)).result],
    'chain-validity': [issuer, () => checkChainValidity({certificates: 'chain'}, chain(endEntity, issuer), doc.now).result, 'chain-valid-at-time',
      (c, der) => checkChainValidity({certificates: 'chain'}, chain(endEntity, der), c.now).result],
    credential: [base, () => selected({certificates: [text(base)]}), 'selected', (c, der) => selected({certificates: [text(der ?? base)], ...c.cert})],
    authorization: [null, () => authorized({status: 200, body: {SAD: 'not-a-real-SAD', expiresIn: 300}}), 'authorized', c => authorized(c.reply)],
    'sign-response': [null, () => acceptResult(held, {...request, operationMode: 'A'}, {responseID: 'r-1'}).result, 'response-pending',
      c => acceptResult(held, {...request, operationMode: 'A'}, c.signResponse).result],
    'sign-request': [null, () => sent({}), 'ready', c => sent(c.request)],
    signature: [null, () => read([accepted]), 'accepted', c => read([text(Buffer.concat([bytes(accepted), hex(c.append)]))])],
    // JSON cannot write an array that also has a member.
    'array-with-signatures': [null, () => read([accepted]), 'accepted',
      () => acceptResult(held, from.signRequest, Object.assign([], {signatures: [accepted]})).result],
    pushed: [null, () => pushed({}, twice.slice(1)), 'requestable', c => pushed(c.change, twice)],
    // FIPS 204 Algorithm 2 line 10 and Algorithm 8 lines 6 and 7, computed here again.
    mu: [null, () => text(externalMu(certifiedKey(base).publicKey, bytes(from.held.document), Buffer.alloc(0))), from.signRequest.hashes[0], c => {
      const context = Buffer.alloc(c.contextLength, 1), {publicKey} = certifiedKey(base), document = bytes(from.held.document);
      if (c.expect === 'assertion') return refused(() => externalMu(publicKey, document, context));
      return externalMu(publicKey, document, context).equals(shake(shake(publicKey), Buffer.from([0, c.contextLength]), context, document)) ? 'same' : 'other';
    }]
  };
  assert.equal(certifiedKey(base).publicKey.length, parameterSets.get(algo).publicKey);
  const ids = new Set(), used = new Set();
  for (const c of doc.cases) {
    assert(!ids.has(c.id) && Object.hasOwn(checks, c.check), c.id);
    ids.add(c.id);
    used.add(c.check);
    const [certificate, unchanged, passes, run] = checks[c.check];
    // Names the case when a check throws.
    const named = f => {try {return f();} catch (e) {throw new Error(e.message.split('\n')[0] + ' ' + c.id, {cause: e});}};
    assert.equal(named(unchanged), passes, c.id + ' without the change');
    let der;
    if (c.edits) {
      der = c.edits.reduce((x, e) => edited(x, e.path, e), certificate);
      assert(!der.equals(certificate) && text(der) === c.certificate, c.id + ' is not its base with these edits');
    }
    assert.equal(named(() => run(c, der)), c.expect, c.id);
  }
  assert.deepEqual([...used].sort(), Object.keys(checks).sort(), 'every check is used');
  return ids.size;
}
