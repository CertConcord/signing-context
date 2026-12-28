import assert from 'node:assert/strict';
import {selectCertificate} from './credinfo.mjs';
import {withNames} from './replylimits.mjs';
import {signerInfoCall} from './signerinfocases.mjs';

// compared-value-cases.json: notations of a name in a credential reply, and values of a SignerInfo that differ right after their outer header.
const rules = {name: 4, 'signer-info': 2};

export function replayComparedValueCases(doc, docs) {
  const ids = new Set(), base = Buffer.from(docs.certKey.certificates[doc.certificate].der, 'base64'), {algo, serialNumber} = doc, call = signerInfoCall(docs.signerInfo, docs);
  const name = rdns => rdns.map(rdn => rdn.map(([type, text]) => [type, 0x0c, Buffer.from(text).toString('hex'), 1]));
  for (const c of doc.cases) {
    assert(!ids.has(c.id) && Object.hasOwn(rules, c.rule), c.id);
    ids.add(c.id);
    if (c.rule === 'signer-info') {
      assert.equal(call(c).result, c.expect, c.id);
      continue;
    }
    const certificates = [withNames(base, name(doc.issuer), name(c.subject)).toString('base64')];
    const got = selectCertificate({}, {key: {status: 'enabled', algo: [algo]}, cert: {status: 'valid', certificates, serialNumber, subjectDN: c.subjectDN}});
    assert.equal(got.result, c.expect, c.id);
    if (c.expect === 'selected') assert.equal(got.subjectDN, 'equal', c.id);
  }
  for (const [rule, n] of Object.entries(rules)) assert.equal(doc.cases.filter(c => c.rule === rule).length, n, rule);
  return ids.size;
}
