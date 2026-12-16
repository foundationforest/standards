// The setups: the proof check keys the library holds are the committed ones, each with its circuit's
// count of public numbers; and no name this package exports is one keys/, hosts/, verifiers/ or
// hosts/conversations/ exports, so an app imports them side by side.

import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { REPORTS_PROOF_KEY } from '../src/reports-key.ts'
import { TRUST_PROOF_KEY } from '../src/trust-key.ts'

const read = (path: string) => readFileSync(new URL(path, import.meta.url), 'utf8')

test('the proof check keys in the library are the committed ones', () => {
  const reports = JSON.parse(read('../proof/reports/setup/verification-key.json'))
  const trust = JSON.parse(read('../proof/trust/setup/verification-key.json'))
  assert.deepEqual(REPORTS_PROOF_KEY, reports)
  assert.deepEqual(TRUST_PROOF_KEY, trust)
  assert.equal(reports.nPublic, 7, 'the hidden sums before and after, the labels, the root, the profile id, the label hash, made for')
  assert.equal(trust.nPublic, 8, 'three numbers, the hash of the label they come from, the root, the profile id, the label hash, made for')
  for (const name of ['reports', 'trust']) {
    const setup = JSON.parse(read(`../proof/${name}/setup/setup.json`))
    assert.equal(setup.parties, 1)
    assert.equal(setup.phase1.sha256, JSON.parse(read('../../verifiers/proof/facts/setup/setup.json')).phase1.sha256, "verifiers' phase 1")
  }
})

test('no name exported here is one keys/, hosts/, verifiers/ or hosts/conversations/ exports', () => {
  // Every name in an index's export lists, types included.
  const names = (path: string) => new Set([...read(path).matchAll(/export \{([^}]*)\}/g)].flatMap((m) => m[1]!.split(',').map((n) => n.replace(/\btype\b/, '').trim()).filter(Boolean)))
  const ours = names('../src/index.ts')
  assert.ok(ours.has('reportsProof') && ours.has('TrustBody'))
  for (const other of ['../../keys/src/index.ts', '../../hosts/src/index.ts', '../../verifiers/src/index.ts', '../../hosts/conversations/src/index.ts']) {
    const shared = [...names(other)].filter((n) => ours.has(n))
    assert.deepEqual(shared, [], other)
  }
})
