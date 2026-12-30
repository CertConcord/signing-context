import assert from 'node:assert/strict';
import {attributeListResults, checkAttributeList} from './attributelist.mjs';
import {edited} from './slhdsachain.mjs';

// attribute-list-cases.json: signed attributes with others than the ones that a check of this component reads. The members have the meaning that they have in
// signing-time-cases.json, and request, settings, algo and status have the same usual values. The expectation is the whole report.
const rules = {'all-read': 8, 'must-be-unsigned': 21, unread: 30, commitment: 28, absent: 2, inputs: 12};
const usual = {request: {certificates: 'single'}, algo: ['2.16.840.1.101.3.4.3.17'], status: 'enabled'};

export function attributeListCall(docs) {
  const certificates = Object.assign({}, ...docs.map(d => d.certificates));
  return given => {
    const c = {...usual, ...given};
    assert(Object.hasOwn(certificates, c.certificate), c.certificate);
    assert(typeof c.document === 'string' && /^(?:[0-9a-f]{2})*$/.test(c.document), 'document');
    const der = (c.edits ?? []).reduce((d, e) => edited(d, e.path, e), Buffer.from(certificates[c.certificate].der, 'base64')).toString('base64');
    const response = {key: {status: c.status, algo: c.algo}, cert: {certificates: [der]}};
    return checkAttributeList({request: c.request, response, settings: c.settings, document: Buffer.from(c.document, 'hex').toString('base64'), cms: c.cms, now: c.now});
  };
}

export function replayAttributeListCases(doc, docs, more) {
  const ids = new Set(), inputs = new Set(), seen = new Set(), run = attributeListCall(docs);
  for (const c of doc.cases) {
    const {id, rule, expect, ...input} = c, key = JSON.stringify(input);
    assert(!ids.has(id) && !inputs.has(key) && Object.hasOwn(rules, rule), id);
    ids.add(id);
    inputs.add(key);
    const got = run(c);
    assert.deepEqual(got, expect, id);
    // A result of its own is alone when there are no signed attributes and has the report otherwise; the result of an earlier check is alone.
    // The check of the cms input refuses a content that has the form of signed attributes, and no result of its own follows.
    assert.equal(attributeListResults.has(got.result), got.result !== 'cms-content-signed-attributes' && (rule === 'absent' || Object.hasOwn(got, 'attributes')), id);
    seen.add(got.result);
    if (got.result !== 'cms-content-signed-attributes') continue;
    // The same case with a content of another form keeps the result that it had.
    const text = Buffer.from('A content that is text.'), again = run({...c, document: text.toString('hex'), cms: {...c.cms, content: text.toString('base64')}});
    assert.deepEqual(again, {result: 'attributes-absent'}, id);
    seen.add(again.result);
  }
  // attribute-list-order-cases.json: the validity check comes before the check of the cms input, and more than two occurrences are counted.
  for (const c of more.cases) {
    assert(!ids.has(c.id), c.id);
    ids.add(c.id);
    assert.deepEqual(run(c), c.expect, c.id);
  }
  assert.equal(more.cases.length, 2);
  // The replay does not drop what is not hexadecimal, and it takes a text only. An empty one goes to the check.
  const first = doc.cases[0], text = first.document;
  for (const document of [text + '0', text + 'zz', text + ' ', [text], undefined]) assert.throws(() => run({...first, document}), {message: 'document'});
  assert.equal(run({...first, document: ''}).result, 'signed-attributes-malformed');
  for (const [rule, n] of Object.entries(rules)) assert.equal(doc.cases.filter(c => c.rule === rule).length, n, rule);
  for (const r of attributeListResults) assert(seen.has(r), r);
  return ids.size;
}
