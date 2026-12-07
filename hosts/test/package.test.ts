// The package as an outside user imports it: by its name, so from dist/, which `npm run build`
// makes first. The root carries the block framing and the intake checks, and neither the host check
// nor the test host; the host check, from its subpath, passes against the test host, from its own.

import assert from 'node:assert/strict'
import { test } from 'node:test'
import * as hosts from '@foundationforest/hosts'
import { checkHost } from '@foundationforest/hosts/check'
import { TestHost } from '@foundationforest/hosts/test-host'

test('each export, imported by the package name', async () => {
  const unit = hosts.blocks(new TextEncoder().encode('a'), new Uint8Array(0))
  assert.deepEqual(hosts.splitUnits(new Uint8Array([...unit, ...unit]), 2), [unit, unit])

  const nothing: hosts.Here = { now: 0, origin: '', profile: () => undefined, holdsEntry: () => false, entryAt: () => undefined, holdsKnock: () => false, closed: () => false }
  const junk = new Uint8Array([1])
  for (const answer of [hosts.checkEntryIn(junk, nothing), hosts.checkKnockIn(junk, nothing), hosts.checkKnocksRequest(junk, 'list', nothing)]) {
    assert.ok('ok' in answer && !answer.ok && answer.error === 'shape', JSON.stringify(answer))
  }

  assert.ok(!('checkHost' in hosts) && !('TestHost' in hosts), 'the root carries neither the host check nor the test host')
  const host = new TestHost()
  await host.listen()
  try {
    assert.deepEqual((await checkHost(host.url)).filter((r) => r.status !== 'ok'), [])
  } finally {
    await host.close()
  }
})
