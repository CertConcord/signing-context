import assert from 'node:assert/strict';
import {serverFault} from './issuer.mjs';
import {readAuthorizationAnswer} from './oauthanswer.mjs';
import {signerInfoCall} from './signerinfocases.mjs';
import {replayCases} from './replay.mjs';

// Vectors for values outside what a rule or a grammar allows. state is replayed with the base values of cases.json.
export function replayValueGrammarCases(doc, bases) {
  for (const c of doc.issuer) assert.equal(serverFault(c.server), c.expect, c.id);
  const base = bases.answer.cases.find(c => c.id === 'answer-code');
  for (const c of doc.answer) {
    const answer = [...base.answer.filter(p => p[0] !== 'code'), [c.name, c.value]];
    assert.equal(readAuthorizationAnswer(base.parameters, answer, base.server).result, c.expect, c.id);
  }
  const call = signerInfoCall(bases.signer.signerInfo, bases.signer);
  const plain = bases.signer.signerInfo.cases.find(c => c.id === 'plain-issuer');
  for (const c of doc.cases) {
    const changed = structuredClone(plain);
    changed.signerInfo.members[1] = c.sid;
    assert.equal(call(changed).result, c.expect, c.id);
  }
  return doc.cases.length + doc.answer.length + doc.issuer.length + replayCases({...bases.state, cases: doc.state});
}
