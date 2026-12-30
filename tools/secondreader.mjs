import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {argument} from './signerinfocases.mjs';
import {signedDataValue} from './signeddatacases.mjs';

// second_reader.py reads the form of a SignerInfo and of a SignedData. It was written from draft.md and RFC 5652 alone. Here it gets the value of each
// example of the two corpora, and every example has one right answer: a result that the form decides is that refusal; an example in faults, whose own
// result comes from the held state or from a step before the value, has a fault of form too and gives the refusal named there; every other value passes.
// An example of the last kind whose result is not the consistent one needs the held state, a certificate or a signature: it is counted as outside.
const form = ['signer-info-malformed', 'signer-version-mismatch', 'signer-digest-parameters', 'signer-signature-parameters', 'signed-data-over-limit',
  'signed-data-malformed', 'signed-data-type-mismatch', 'signed-data-unsupported', 'signed-data-signer-count', 'signed-data-version-mismatch'];
const faults = {
  'signer-info/expired-and-not-a-string': 'signer-info-malformed',
  'signer-info/other-content-and-not-a-string': 'signer-info-malformed',
  'signer-info/digest-and-its-parameters': 'signer-digest-parameters',
  'signer-info/signature-algorithm-and-its-parameters': 'signer-signature-parameters',
  'signed-data/expired-and-not-a-string': 'signed-data-malformed',
  'signed-data/other-content-and-not-a-string': 'signed-data-malformed',
  'signed-data/other-content-and-over-the-limit': 'signed-data-over-limit',
  'signed-data/digests-empty': 'signed-data-digest-missing',
  'signed-data/digest-and-content-type': 'signed-data-digest-missing',
};
const consistent = {'signer-info': 'signer-info-consistent', 'signed-data': 'signed-data-consistent'};

function python(script, input) {
  const command = process.env.PYTHON || (process.platform === 'win32' ? 'python' : 'python3');
  const run = spawnSync(command, ['-I', '-B', fileURLToPath(new URL(script, import.meta.url))], {input, encoding: 'utf8', maxBuffer: 1 << 24, timeout: 300000});
  assert.equal(run.status, 0, `${script}: ${run.error?.message ?? run.stderr}`);
  return run.stdout;
}

export function replaySecondReader(signerInfo, signedData, docs, verdicts) {
  python('test_second_reader.py', '');
  const build = signedDataValue(signedData, docs);
  const examples = [
    ...signerInfo.cases.map(c => ({id: 'signer-info/' + c.id, kind: 'signer-info', value: argument(signerInfo.sources[c.source], c.signerInfo), expect: c.expect})),
    ...signedData.cases.map(c => ({id: 'signed-data/' + c.id, kind: 'signed-data', value: build(c).value, expect: c.expect})),
  ];
  const answers = JSON.parse(python('second_reader.py', JSON.stringify(examples.map(({id, kind, value}) => ({id, kind, value})))));
  let judged = 0, outside = 0;
  const differences = [];
  for (const {id, kind, expect} of examples) {
    const {verdict, rule} = answers[id], refusal = faults[id] ?? (form.includes(expect) ? expect : null);
    const agrees = refusal ? verdict === 'refused' && rule === refusal : verdict === 'accepted';
    if (refusal || expect === consistent[kind]) judged++; else outside++;
    if (!agrees) differences.push({id, expect, verdict, rule});
  }
  for (const id of Object.keys(faults)) assert(Object.hasOwn(answers, id), id);
  if (verdicts) return {judged, outside, differences};
  assert.deepEqual(differences, [], 'second reader');
  return {judged, outside};
}
