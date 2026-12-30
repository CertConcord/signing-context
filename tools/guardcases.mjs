import assert from 'node:assert/strict';
import {checkStatusInputs, replayHostCases} from './hosts.mjs';
import {replayOriginCases} from './origin.mjs';
import {replayRemoteCases} from './remote.mjs';
import {replayCases} from './replay.mjs';

// Vectors for single rules. Each of the first four lists is replayed with the base values of the corpus whose form it has; statusInputs holds requests.
export function replayGuardCases(doc, bases) {
  for (const c of doc.statusInputs) assert.equal(checkStatusInputs(c.request), c.expect, c.id);
  // A hole in the list, which JSON cannot write.
  assert.equal(checkStatusInputs({ceremony: 'authentication', allowCredentials: ['a', , ], statusByCredential: {a: {}, b: {}}}), 'status-inputs-invalid');
  // A member that is no own enumerable member of the map is no entry, which JSON cannot write.
  assert.equal(checkStatusInputs({ceremony: 'authentication', allowCredentials: ['a'], statusByCredential: Object.defineProperty({b: {}}, 'a', {value: {}})}), 'status-inputs-credential-mismatch');
  return doc.statusInputs.length + replayCases({...bases.state, cases: doc.state}) + replayHostCases({...bases.host, cases: doc.host}) +
    replayOriginCases({...bases.origin, cases: doc.origin}) + replayRemoteCases({...bases.remote, cases: doc.remote});
}
