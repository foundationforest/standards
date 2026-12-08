// The package as an outside user imports it: by its name, so from dist/, which `npm run build`
// makes first, with hosts' from its own dist/. The root carries the intake checks, and neither the
// host check nor the test host; the host check, from its subpath, passes against the test host, from
// its own.

import assert from 'node:assert/strict'
import { test } from 'node:test'
import * as hosts from '@foundationforest/hosts'
import * as conversations from '@foundationforest/conversations'
import { checkHost } from '@foundationforest/conversations/check'
import { TestHost } from '@foundationforest/conversations/test-host'

test('each export, imported by the package name', async () => {
  // The intake checks, against a host that holds nothing: a refusal is hosts' HostError, so hosts' refusal reads it.
  const nothing: conversations.KnockHere = { now: Date.now(), origin: '', profile: () => undefined, holdsKnock: () => false, closed: () => false }
  const junk = new Uint8Array([1])
  for (const answer of [conversations.checkKnockIn(junk, nothing), conversations.checkKnocksRequest(junk, 'list', nothing)]) {
    assert.ok('ok' in answer && !answer.ok && answer.error === 'shape', JSON.stringify(answer))
  }
  assert.throws(() => conversations.readItem(junk), (err) => hosts.refusal(err).error === 'shape')
  assert.deepEqual([...conversations.ALL_CODES], [...hosts.CODES, ...conversations.CONVERSATION_CODES])

  assert.ok(!('checkHost' in conversations) && !('TestHost' in conversations), 'the root carries neither the host check nor the test host')
  const host = new TestHost()
  await host.listen()
  try {
    assert.deepEqual((await checkHost(host.url)).filter((r) => r.status !== 'ok'), [])
  } finally {
    await host.close()
  }
})
