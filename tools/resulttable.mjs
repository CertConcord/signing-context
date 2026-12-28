import assert from 'node:assert/strict';

// Compares the table of draft.md that gives the order of the results with the checkers, in both directions: each row must have the results that
// the code of its function returns, in the order in which they stand there, and nothing else. The checkers test one rule after the other, so
// this is the order of their rules. The results that end a check without a refusal are named here and do not stand in the table.
// It reads the text of the code. It does not see a refusal that is not written as a return of the function, and it does not see an order that the
// code gives in another way than by its lines. It skips a returned expression that stands in the set passed, also when a variable only happens
// to have such a name, and it does not count a call that directly follows the opening of an if condition.
// That an input with two faults gets the first of two results is shown by the vectors.
const rows = [
  ['Certified key', 'certkey', 'certifiedKey', ['certified']],
  ['Certificate selection', 'credinfo', 'selectCertificate', ['selected']],
  ['Credential list', 'credlist', 'readCredentialList', ['selected']],
  ['Validity', 'validity', 'checkValidity', ['valid']],
  ['Certificate chain', 'chain', 'checkChain', ['chain-consistent']],
  ['CMS input', 'cms', 'checkCmsInput', ['cms-consistent']],
  ['Signing certificate', 'signingcert', 'checkAttribute', ['signing-certificate-consistent']],
  ['Algorithm protection', 'algorithmprotection', 'checkCopy', ['algorithm-protection-consistent']],
  ['Returned signature', 'signresult', 'readSignatures', ['accepted']],
  ['SignerInfo', 'signerinfo', 'checkSignerInfo', ['signer-info-consistent']],
  ['SignedData', 'signeddata', 'checkSignedData', ['signed-data-consistent']],
  ['Key binding', 'privkey', 'bindPrivateKey', ['bound']],
  ['Post-quantum statement', 'pqclaim', 'pqClaim', ['claim-allowed']],
  ['Challenge request', 'challenge', 'checkChallengeRequest', ['requestable']],
  ['Challenge reply', 'challenge', 'readChallenge', ['challenge-sent', 'challenge-received']]
];
// A call whose results the table names as a whole, and a call whose results it lists.
const named = {checkSignerInfo: 'a result of the SignerInfo', checkValidity: 'a result of the validity', checkCmsInput: 'a result of the CMS input', checkAlgorithmProtection: 'a result of the algorithm protection', checkSigningCertificate: 'a result of the signing certificate', certifiedKey: 'a result of the certified key', selectCertificate: 'a result of the selection', checkChallengeRequest: 'a result of the challenge request'};
const listed = {noBody: 'discovery', restated: 'credinfo', signedBy: 'chain'};
// The expressions that return the result of such a call, and those that return no result.
const passed = new Set(['certified.result', 'selected.result', 'validity.result', 'input', 'signer', 'checked', 'protection', 'unread', 'contradiction', 'alg']), none = new Set(['{shows}', 'null']);

function bodyOf(source, name) {
  const lines = source.split('\n'), first = lines.findIndex(l => new RegExp(`^(?:export )?function ${name}\\(`).test(l));
  assert(first >= 0, name);
  return lines.slice(first + 1, lines.indexOf('}', first)).map(l => l.replace(/ *\/\/ .*$/, '')).join('\n');
}

export function codeResults(read, module, name, done) {
  const source = read(`tools/${module}.mjs`), body = bodyOf(source, name), found = [];
  let prefixes = null, group = [];
  const close = () => {
    for (const p of prefixes ?? ['']) for (const r of group) found.push(r.replace('${prefix}', p));
    group = [];
  };
  // A loop over a list of prefixes, a call, or a return with the list of words that stands before it.
  for (const m of body.matchAll(/\bof ([A-Z]+)\)|\b([A-Za-z]+)\(|return ([^;]*);/g)) {
    if (m[1]) {
      close();
      const list = source.split('\n').find(l => l.startsWith(`const ${m[1]} = `));
      prefixes = [...list.matchAll(/'([a-z-]+)'\]/g)].map(x => x[1]);
    } else if (m[2]) {
      if (Object.hasOwn(named, m[2])) group.push(named[m[2]]);
      // A call inside a condition gives its result to that condition alone.
      if (Object.hasOwn(listed, m[2]) && !/\bif \($/.test(body.slice(0, m.index))) group.push(...codeResults(read, listed[m[2]], m[2], done));
    } else {
      const text = m[3], value = /^\{result: ((?:`[^`]*`|[^,`}])*)/.exec(text)?.[1] ?? text;
      if (passed.has(value) || none.has(value)) continue;
      const words = /\[([^\]]*)\]\.includes\([^()]*\)\) $/.exec(body.slice(0, m.index))?.[1].match(/[a-z-]+/g);
      const results = [...value.matchAll(/'([^']*)'|`([^`]*)`/g)].map(x => x[1] ?? x[2]);
      assert(results.length > 0, `${name}: ${text}`);
      for (const r of results) {
        if (r.includes('${shows[member]}')) group.push(...words.map(w => r.replace('${shows[member]}', w)));
        else if (!done.includes(r)) group.push(r);
      }
    }
  }
  close();
  assert(found.every(r => !r.includes('$')), name);
  return found.filter((r, i) => r !== found[i - 1]);
}

export function checkResultTable(read) {
  const lines = read('draft.md').split('\n'), head = lines.indexOf('| Check | Results of a refusal, in the order of the rules |');
  assert(head >= 0, 'the table of the order of the results');
  const table = lines.slice(head + 2, lines.indexOf('', head)).map(l => l.split(' | '));
  assert.deepEqual(table.map(([name]) => name.slice(2)), rows.map(([name]) => name), 'rows of the table of results');
  for (const [i, [name, module, called, done]] of rows.entries()) {
    const inTable = table[i][1].match(/(?<=`)[a-z0-9]+(?:-[a-z0-9]+)+(?=`)|a result of the [A-Za-z]+(?: [a-z]+)*/g);
    assert.deepEqual(inTable, codeResults(read, module, called, done), `results of the row ${name}`);
  }
}
