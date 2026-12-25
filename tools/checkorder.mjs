import assert from 'node:assert/strict';
import {readAuthorization} from './authorization.mjs';
import {certifiedKey} from './certkey.mjs';
import {checkChainValidity} from './chain.mjs';
import {selectCertificate} from './credinfo.mjs';
import {checkOAuthAuthorizationRequest} from './oauthrequest.mjs';
import {pqClaim} from './pqclaim.mjs';
import {bindPrivateKey} from './privkey.mjs';
import {acceptPoll, acceptResult, acceptSignHash, checkSignRequest} from './signresult.mjs';
import {checkValidity} from './validity.mjs';

// Replays check-order-cases.json: inputs with two faults, where the result names the rule that comes first, and values of an
// oauth2/authorize request that are not strings. Each case is made from an accepted input of another corpus.
const counts = {'certified-key': 9, selection: 9, validity: 7, signature: 2, binding: 7, 'post-quantum': 3, parameters: 6, 'refused-body': 2, 'held-request': 2, chain: 4};

export function replayCheckOrderCases(doc, certKeyDoc, keyDoc, resultDoc, claimDoc, requestDoc, chainDoc) {
  const certificates = new Map(Object.entries(certKeyDoc.certificates).map(([id, c]) => [id, c.der])), used = new Set();
  for (const [id, c] of Object.entries(doc.certificates)) {
    assert(!certificates.has(id) && Buffer.from(c.der, 'base64').toString('base64') === c.der, id);
    assert(c.how === undefined ? c.der !== certificates.get(c.base) && typeof c.changed === 'string' : typeof c.how === 'string', id);
    certificates.set(id, c.der);
  }
  // An element is the id of a certificate, or an object with the id of one of chain-validity-cases.json; other text is used as it is.
  const der = id => {
    if (typeof id === 'object') return chainDoc.certificates[id['chain-validity']].der;
    used.add(id);
    return certificates.get(id) ?? id;
  };
  const response = r => {
    const copy = structuredClone(r);
    if (copy.cert) copy.cert.certificates = copy.cert.certificates.map(der);
    return copy;
  };
  const named = (from, id) => structuredClone(from.cases.find(c => c.id === id));
  const run = {
    'certified-key': c => certifiedKey(Buffer.from(der(c.certificate), 'base64')).result,
    selection: c => selectCertificate(c.request, response(c.response)).result,
    validity: c => checkValidity(c.request, response(c.response), c.now).result,
    chain: c => {
      const got = checkChainValidity(c.request, response(c.response), c.now);
      assert.equal(got.index, c.index, c.id);
      return got.result;
    },
    signature: c => {
      const {held, signRequest, signResponse} = named(resultDoc, 'accepted-ml-dsa-44');
      held.response.cert.certificates = held.response.cert.certificates.map(x => der(x.certificate));
      assert.equal(acceptResult(held, signRequest, signResponse).result, 'accepted', c.id);
      let list = c.signatures;
      if (c.flip) {
        // 2420 bytes leave four unused bits in the last character before the padding.
        const s = signResponse.signatures[0], alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
        list = [(s[0] === 'A' ? 'B' : 'A') + s.slice(1, -2) + alphabet[alphabet.indexOf(s.at(-2)) + 1] + '='];
        assert.notEqual(Buffer.from(list[0], 'base64').toString('base64'), list[0], c.id);
      }
      return acceptResult(held, signRequest, {signatures: list}).result;
    },
    binding: c => {
      const base = Buffer.from(keyDoc.keys[c.base].der, 'base64'), key = Buffer.from(c.key, 'base64');
      assert(key.toString('base64') === c.key && !key.equals(base) && typeof c.changed === 'string', c.id);
      return bindPrivateKey(key, Buffer.from(der(c.certificate), 'base64')).result;
    },
    'post-quantum': c => {
      const claim = named(claimDoc, c.base);
      assert.equal(pqClaim(claim), 'claim-allowed', c.id);
      return pqClaim({...claim, ...c.set});
    },
    parameters: c => {
      const {auth, signRequest, parameters} = named(requestDoc, 'parameters');
      assert.equal(checkOAuthAuthorizationRequest({auth}, signRequest, parameters).result, 'requestable', c.id);
      return checkOAuthAuthorizationRequest({auth}, signRequest, [...parameters.filter(p => p[0] !== c.add[0]), c.add]).result;
    },
    'refused-body': c => {
      const reply = {status: c.status, get body() {throw new Error('body read');}};
      return readAuthorization({method: 'credentials/authorize', sentAt: 1800000000}, reply).result;
    },
    'held-request': c => {
      const {held, signRequest, signResponse} = named(resultDoc, 'accepted-ml-dsa-44'), credentialID = 'credential-01';
      held.response.cert.certificates = held.response.cert.certificates.map(x => der(x.certificate));
      const state = {...held, credentialID, responseID: 'response-01', clientIdLookup: true}, request = {...signRequest, credentialID, ...c.set};
      assert.equal(checkSignRequest(state, request).result, 'client-id-invalid', c.id);
      for (const name of ['clientData', 'validity_period', 'response_uri']) {
        const one = {...signRequest, credentialID, operationMode: 'A', [name]: c.set[name]};
        assert.notEqual(checkSignRequest({...state, clientIdLookup: false}, one).result, 'ready', c.id);
      }
      return (c.reply === 'poll' ? acceptPoll(state, request, {requestID: 'response-01', status: 202}) : acceptSignHash(state, request, {status: 200, body: signResponse})).result;
    }
  };
  const ids = new Set();
  for (const c of doc.cases) {
    assert(!ids.has(c.id), c.id);
    ids.add(c.id);
    assert.equal(run[c.check](c), c.expect, c.id);
  }
  for (const [check, n] of Object.entries(counts)) assert.equal(doc.cases.filter(c => c.check === check).length, n, check);
  for (const id of Object.keys(doc.certificates)) assert(used.has(id), id);
  return doc.cases.length;
}
