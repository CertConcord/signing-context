import assert from 'node:assert/strict';
import {checkSigningTime, signingTimeResults} from './signingtime.mjs';
import {edited} from './slhdsachain.mjs';

// signing-time-cases.json: the time in a signing-time attribute beside the certificate, the clock and the limits of the client. certificate names one of
// cert-key-cases.json or validity-cases.json, edits change it in the form that extension-value-cases.json describes, and status is the one of the key.
// request, settings, algo and status are what the check gets; one that a case does not have is the usual value below. document is whole hexadecimal, in small letters, and can be empty.
// The expectation is the whole report.
const rules = {'near-clock': 10, clock: 8, certificate: 22, 'private-key-period': 14, several: 9, absent: 4, limits: 21, earlier: 18};

const usual = {request: {certificates: 'single'}, algo: ['2.16.840.1.101.3.4.3.17'], status: 'enabled'};

export function signingTimeCall(docs) {
  const certificates = Object.assign({}, ...docs.map(d => d.certificates));
  return given => {
    const c = {...usual, ...given};
    assert(Object.hasOwn(certificates, c.certificate), c.certificate);
    assert(typeof c.document === 'string' && /^(?:[0-9a-f]{2})*$/.test(c.document), 'document');
    const der = (c.edits ?? []).reduce((d, e) => edited(d, e.path, e), Buffer.from(certificates[c.certificate].der, 'base64')).toString('base64');
    const response = {key: {status: c.status, algo: c.algo}, cert: {certificates: [der]}};
    return checkSigningTime({request: c.request, response, settings: c.settings, document: Buffer.from(c.document, 'hex').toString('base64'), cms: c.cms, now: c.now}, c.limits);
  };
}

export function replaySigningTimeCases(doc, docs) {
  const ids = new Set(), inputs = new Set(), seen = new Set(), run = signingTimeCall(docs);
  for (const c of doc.cases) {
    const {id, rule, expect, ...input} = c, key = JSON.stringify(input);
    assert(!ids.has(id) && !inputs.has(key) && Object.hasOwn(rules, rule), id);
    ids.add(id);
    inputs.add(key);
    const got = run(c);
    assert.deepEqual(got, expect, id);
    // A report of its own, or the result of an earlier check. The check of the cms input refuses a content that has the form of signed attributes.
    const refused = got.result === 'cms-content-signed-attributes';
    assert.equal(signingTimeResults.has(got.result), !refused && rule !== 'earlier', id);
    seen.add(got.result);
    if (!refused) continue;
    // The same case with a content of another form keeps the result that it had.
    const text = Buffer.from('A content that is text.'), again = run({...c, document: text.toString('hex'), cms: {...c.cms, content: text.toString('base64')}});
    assert.deepEqual(again, {result: 'signing-time-absent'}, id);
    seen.add(again.result);
  }
  // The replay does not drop what is not hexadecimal, and it takes a text only. An empty one goes to the check.
  const first = doc.cases[0], text = first.document;
  for (const document of [text + '0', text + 'zz', text + ' ', [text], undefined]) assert.throws(() => run({...first, document}), {message: 'document'});
  assert.equal(run({...first, document: ''}).result, 'signed-attributes-malformed');
  for (const [rule, n] of Object.entries(rules)) assert.equal(doc.cases.filter(c => c.rule === rule).length, n, rule);
  for (const r of signingTimeResults) assert(seen.has(r), r);
  return ids.size;
}
