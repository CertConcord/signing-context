import assert from 'node:assert/strict';
import {readSigningKey} from './previewsign.mjs';
import {runAuthorization} from './renewal.mjs';

// grant-time-format-cases.json: runs holds the exchanges and the submission time of runAuthorization, keys the inputs of readSigningKey.
export function replayGrantTimeFormatCases(doc) {
  for (const c of doc.runs) assert.equal(runAuthorization(c.exchanges, {credentialID: 'credential-01'}, c.now).result, c.expect, c.id);
  for (const c of doc.keys) assert.equal(readSigningKey(c.expected, c.generated).result, c.expect, c.id);
  return doc.runs.length + doc.keys.length;
}
