// A busy host (hosts/README.md, Hosts): each call conversations adds waits as long as the host's
// Retry-After says, as hosts' calls do, and sends the same request once more.

import assert from 'node:assert/strict'
import { test } from 'node:test'
import { newKey } from '@foundationforest/keys'
import { type Body, type WriteOutcome, addItems, addressOf, flagsFor, giveNotes, knock, leaveKnocks, listKey, listKnock, listKnocks, profileEntry, raiseFlags, readItems, removeKnock, removeRequest, startItem, write } from './lib.ts'
import { FOLDER, PHONE, asPhone, main, phone } from './fixtures.ts'
import { startHost } from './helpers.ts'

const taken = (outcomes: WriteOutcome[]) => assert.ok(outcomes.every((o) => o.status === 200 && o.results.every((r) => r.ok)), JSON.stringify(outcomes))

test('each call that sends a request, its host busy once, waits and sends it once more', async (t) => {
  const h = await startHost()
  t.after(() => h.close())
  const now = Date.now()
  const rights = ['read-conversations', 'write-conversations'] as const
  const profile = profileEntry(main, await giveNotes(main.secret, { hosts: [h.url], knock: (await listKnock(main.secret, 1)) as Body, keys: [listKey(phone, PHONE, [...rights])] as unknown as Body[] }), now)
  taken(await write([h.url], [profile]))
  const K = newKey()
  const start = await startItem(asPhone, K, h.url, [FOLDER], now)
  const k = await knock(K, h.url, profile)
  const flags = await flagsFor(K, [FOLDER])
  const address = await addressOf(K)
  /** The call, its host busy for the first request: what it gives came from the request sent once more. */
  const busy = async <T>(call: () => Promise<T>): Promise<T> => {
    h.busy = 0
    const out = await call()
    assert.equal(h.busy, undefined, 'the host was never asked')
    return out
  }
  taken([await busy(() => addItems(h.url, [start]))])
  taken(await busy(() => leaveKnocks([h.url], [k])))
  taken(await busy(() => raiseFlags([h.url], flags)))
  assert.equal((await busy(() => readItems(h.url, address))).rows.length, 1)
  assert.equal((await busy(() => listKnocks(h.url, asPhone, Date.now()))).rows.length, 1)
  assert.equal((await busy(() => removeKnock(h.url, removeRequest(asPhone, k.fields.knock, Date.now())))).ok, true)
})
