import assert from 'node:assert/strict';
import {Malformed, dotted} from './der.mjs';

// dotted-identifier-cases.json: the content octets of an OBJECT IDENTIFIER and its dotted form, or null for octets that X.690 section 8.19 does not allow. Lengths
// of a part from one digit to 300, since the reader takes another way from eight digits on.
const rules = {digits: 12, first: 10, form: 8, length: 38};

export function readDotted(octets) {
  try {
    return dotted(Buffer.from(octets, 'hex'));
  } catch (e) {
    if (e instanceof Malformed) return null;
    throw e;
  }
}

export function replayDottedIdentifierCases(doc) {
  const ids = new Set(), inputs = new Set();
  for (const {id, rule, octets, expect} of doc.cases) {
    assert(!ids.has(id) && !inputs.has(octets) && Object.hasOwn(rules, rule), id);
    ids.add(id);
    inputs.add(octets);
    assert.equal(readDotted(octets), expect, id);
  }
  for (const [rule, n] of Object.entries(rules)) assert.equal(doc.cases.filter(c => c.rule === rule).length, n, rule);
  return ids.size;
}
