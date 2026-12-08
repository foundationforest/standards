// A busy host (README.md, Hosts): each call that sends a request waits as long as the host's
// Retry-After says, 30 seconds at most, and sends the same request once more. A longer wait, a 503
// that gives no whole seconds, or a second 503, it gives back as it is.

import assert from 'node:assert/strict'
import { test } from 'node:test'
import { newKey } from '@foundationforest/keys'
import { utf8 } from '../src/bytes.ts'
import { type WriteOutcome, addItems, fetchFile, leaveKnocks, listKnocks, raiseFlags, readAll, readFolder, readItems, readPage, removeKnock, upload, write } from '../src/client.ts'
import { addressOf, startItem } from '../src/conversations.ts'
import { type Body, entry, profileEntry } from '../src/entry.ts'
import { fileOf } from '../src/files.ts'
import { flagsFor, knock, listRequest, removeRequest } from '../src/knocks.ts'
import { giveNotes, listKey, listKnock } from '../src/notes.ts'
import { FOLDER, PHONE, asPhone, listingBody, main, phone } from './fixtures.ts'
import { startHost } from './helpers.ts'

const taken = (outcomes: WriteOutcome[]) => assert.ok(outcomes.every((o) => o.status === 200 && o.results.every((r) => r.ok)), JSON.stringify(outcomes))

test('each call that sends a request, its host busy once, waits and sends it once more', async (t) => {
  const h = await startHost()
  t.after(() => h.close())
  const now = Date.now()
  const photo = utf8('a photo')
  const name = fileOf(photo, 'image/png')
  const rights = ['write', 'read-conversations', 'write-conversations'] as const
  const profile = profileEntry(main, await giveNotes(main.secret, { hosts: [h.url], knock: (await listKnock(main.secret, 1)) as Body, keys: [listKey(phone, PHONE, [...rights])] as unknown as Body[] }), now)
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
  taken(await busy(() => write([h.url], [profile, entry(asPhone, 'listing/a', listingBody('a'), now, [name])])))
  assert.equal((await busy(() => upload([h.url], photo, 'image/png')))[0]!.ok, true)
  taken([await busy(() => addItems(h.url, [start]))])
  taken(await busy(() => leaveKnocks([h.url], [k])))
  taken(await busy(() => raiseFlags([h.url], flags)))
  assert.equal((await busy(() => readPage(h.url, { folder: FOLDER }))).entries.length, 2)
  assert.equal((await busy(() => readAll(h.url))).entries.length, 2)
  assert.deepEqual((await busy(() => readFolder([h.url], FOLDER, now))).failed, [])
  assert.equal((await busy(() => readItems(h.url, address))).rows.length, 1)
  assert.equal((await busy(() => listKnocks(h.url, listRequest(asPhone, Date.now())))).rows.length, 1)
  assert.deepEqual((await busy(() => fetchFile([h.url], name.sha256)))?.bytes, photo)
  assert.equal((await busy(() => removeKnock(h.url, removeRequest(asPhone, k.fields.knock, Date.now())))).ok, true)
})

test('a call waits as long as the host asks, within its read timeout', async (t) => {
  const h = await startHost()
  t.after(() => h.close())
  h.busy = 1
  const before = performance.now()
  await readPage(h.url)
  assert.ok(performance.now() - before >= 990, 'it did not wait a second')
  h.busy = 1
  await assert.rejects(readPage(h.url, { timeout: 200 }), { name: 'TimeoutError' })
})

test('a 503 is waited on only with Retry-After in whole seconds, 30 or less, and only once; the request sent again carries the same payment', async () => {
  const e = entry(asPhone, 'listing/a', listingBody('a'), Date.now())
  for (const [after, sends] of [['0', 2], ['31', 1], ['1.5', 1], ['Wed, 09 Dec 2026 12:00:00 GMT', 1], [null, 1]] as const) {
    const payments: Array<string | null> = []
    let paid = 0
    const busy: typeof fetch = async (_, init) => {
      payments.push(new Headers(init?.headers).get('forest-payment'))
      return new Response(null, { status: 503, headers: after === null ? {} : { 'retry-after': after } })
    }
    const [outcome] = await write(['https://busy.example'], [e], { fetch: busy, payment: () => `paid ${++paid}` })
    assert.deepEqual([outcome!.status, payments], [503, Array(sends).fill('paid 1')], `a write, Retry-After: ${after}`)
    payments.length = 0
    await assert.rejects(readPage('https://busy.example', { fetch: busy }), /answered 503/)
    assert.equal(payments.length, sends, `a read, Retry-After: ${after}`)
  }
})
