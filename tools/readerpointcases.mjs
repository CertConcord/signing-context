import assert from 'node:assert/strict';
import {runFlow} from './authorization.mjs';
import {runAuthorization} from './renewal.mjs';
import {approvalMismatch, checkTokenUse, readAuthorizationAnswer, readTokenReply} from './oauthanswer.mjs';
import {readPushedReply} from './pushed.mjs';
import {checkServerSupport} from './serversupport.mjs';
import {signerInfoCall} from './signerinfocases.mjs';
import {bindPrivateKey} from './privkey.mjs';
import {checkTokenRequest} from './tokenrequest.mjs';

// reader-point-cases.json. docs has the corpora that give each check its base values: answer (oauth-answer-cases.json), support (server-support-cases.json),
// signerInfo and the documents that its call takes, certKey, and tokenRequest (token-request-cases.json).
export function replayReaderPointCases(doc, docs) {
  const hash = x => Buffer.from(x, 'base64'), ids = new Set(), inputs = new Set();
  const answer = docs.answer.cases.find(c => c.id === 'answer-code'), token = docs.answer.cases.find(c => c.check === 'reply' && c.expect.result === 'authorized');
  const use = docs.answer.cases.find(c => c.check === 'use' && c.expect.result === 'usable'), exchange = docs.tokenRequest.cases.find(c => c.id === 'request');
  const without = (parameters, name) => parameters.filter(p => p[0] !== name);
  const run = {
    flow: c => runFlow(c.exchanges).result,
    renewal: c => runAuthorization(c.exchanges, {credentialID: 'credential-01'}, c.now).result,
    granted: c => approvalMismatch([c.entry], {credentialID: c.entry.credentialID, hash: hash(c.entry.documentDigests[0].hash)}),
    support: c => checkServerSupport({oauth2Servers: c.servers}, docs.support.parameters.details, c.server).result,
    answer: c => readAuthorizationAnswer(without(answer.parameters, c.omit), answer.answer, answer.server).result,
    pushed: c => readPushedReply({parameters: without(answer.parameters, c.omit), sentAt: 1800000000}, {status: 201, body: {request_uri: 'urn:example:request', expires_in: 60}}).result,
    token: c => readTokenReply({...token.held, parameters: without(token.held.parameters, c.omit)}, token.reply).result,
    use: c => checkTokenUse({...use.authorization, parameters: without(use.authorization.parameters, c.omit)}, use.signRequest, use.now).result,
    'token-request': c => checkTokenRequest(without(exchange.parameters, c.omit), exchange.answer, exchange.tokenRequest, exchange.server).result,
    'signer-info': c => signerInfoCall(docs.signerInfo, docs)(c).result,
    'private-key': c => bindPrivateKey(hash(c.key), Buffer.from(docs.certKey.certificates[c.certificate].der, 'base64')).result,
  };
  for (const c of doc.cases) {
    const {id, expect, ...input} = c, key = JSON.stringify(input);
    assert(!ids.has(id) && !inputs.has(key) && Object.hasOwn(run, c.check), id);
    ids.add(id);
    inputs.add(key);
    assert.equal(run[c.check](c), expect, id);
  }
  return ids.size;
}
