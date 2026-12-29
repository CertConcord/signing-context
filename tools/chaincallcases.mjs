import assert from 'node:assert/strict';
import {checkChain, checkChainValidity} from './chain.mjs';
import {publicKey} from './mu.mjs';
import {checkListedIssuers} from './signingcertchain.mjs';

// Replays chain-call-cases.json. A case of the rule import names the elements of an array and the calls of settings.importKey that throw, counted from 1. imports
// has the elements whose key is imported, in the order of the calls, also of those that throw, and unfailed is the result of a later check in which no call throws. The other cases have
// the member certificates of the credentials/info request, or leave it out, over an array that is consistent, or over the elements that they name. status is the status of the key, and response null
// is a response that is not there.
const rules = {import: 20, last: 2, mode: 33, place: 12};
const key = {status: 'enabled', algo: ['2.16.840.1.101.3.4.3.17']};
const checks = {
  chain: (request, response, c, settings) => checkChain(request, response, settings),
  'chain-validity': (request, response, c, settings) => checkChainValidity(request, response, c.now, settings),
  'listed-issuers': (request, response, c, settings) => checkListedIssuers({request, response, settings})
};

// The element whose certificate has the raw key.
const holder = (list, raw) => {
  const found = [...list.keys()].filter(i => list[i].includes(raw));
  assert.equal(found.length, 1, 'one element has the key');
  return found[0];
};

export function replayChainCallCases(doc, chainDocs) {
  const ids = new Set(), inputs = new Set();
  const der = name => [doc, ...chainDocs].map(d => d.certificates[name]?.der).find(x => x !== undefined);
  const consistent = ['ee-by-ca1', 'ca1-by-root', 'root-self-signed'];
  for (const c of doc.cases) {
    const {id, rule, expect, imports, unfailed, ...rest} = c, input = JSON.stringify(rest);
    assert(!ids.has(id) && !inputs.has(input) && Object.hasOwn(rules, rule), id);
    ids.add(id);
    inputs.add(input);
    const certificates = (c.chain ?? consistent).map(der), response = {key: {...key, status: c.status ?? key.status}, cert: {certificates}}, check = checks[c.check];
    if (rule !== 'import') {
      const request = Object.hasOwn(c, 'certificates') ? {certificates: c.certificates} : {};
      assert.equal(check(request, c.response === null ? null : response, c).result, expect, id);
      continue;
    }
    const list = certificates.map(x => Buffer.from(x, 'base64')), request = {certificates: 'chain'}, imported = [];
    let fails = c.fails;
    const importKey = (set, raw) => {
      imported.push(holder(list, raw));
      if (fails.includes(imported.length)) throw new Error('unsupported');
      return publicKey(set, raw);
    };
    assert.equal(check(request, response, c, {importKey}).result, expect, id);
    assert.deepEqual(imported, imports, id + ' imports');
    // The same function is called again in a later check.
    imported.length = 0;
    fails = [];
    assert.equal(check(request, response, c, {importKey}).result, unfailed, id + ' later');
    assert.deepEqual(imported, imports, id + ' later imports');
  }
  for (const [rule, n] of Object.entries(rules)) assert.equal(doc.cases.filter(c => c.rule === rule).length, n, rule);
  return ids.size;
}
