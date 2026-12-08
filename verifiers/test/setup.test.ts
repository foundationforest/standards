// The setups: the proof check keys the library holds are the committed ones, each with its circuit's
// count of public numbers; and no name this package exports is one keys/ or hosts/ exports, so an
// app imports all three side by side.

import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { FACTS_PROOF_KEY } from '../src/facts-key.ts'
import { VERIFICATION_PROOF_KEY } from '../src/verification-key.ts'

const read = (path: string) => readFileSync(new URL(path, import.meta.url), 'utf8')

test('the proof check keys in the library are the committed ones', () => {
  const verification = JSON.parse(read('../proof/verification/setup/verification-key.json'))
  const facts = JSON.parse(read('../proof/facts/setup/verification-key.json'))
  assert.deepEqual(VERIFICATION_PROOF_KEY, verification)
  assert.deepEqual(FACTS_PROOF_KEY, facts)
  assert.equal(verification.nPublic, 6, 'the profile id, the label hash, the key x and y, the name hash, made for')
  assert.equal(facts.nPublic, 23, "the verification proof's six, eight slots of name and value, the match number")
})

test('no name exported here is one keys/ or hosts/ exports', () => {
  // Every name in an index's export lists, types included.
  const names = (path: string) => new Set([...read(path).matchAll(/export \{([^}]*)\}/g)].flatMap((m) => m[1]!.split(',').map((n) => n.replace(/\btype\b/, '').trim()).filter(Boolean)))
  const ours = names('../src/index.ts')
  assert.ok(ours.has('signPerson') && ours.has('VerifierSignature'))
  for (const other of ['../../keys/src/index.ts', '../../hosts/src/index.ts']) {
    const shared = [...names(other)].filter((n) => ours.has(n))
    assert.deepEqual(shared, [], other)
  }
})
