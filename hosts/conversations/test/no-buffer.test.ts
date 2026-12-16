// The library as a browser runs it: with no Buffer. Node's global is taken away before the library
// loads; then a conversation starts at a real host, knocks, and is read back through its knock.

import assert from 'node:assert/strict'
import { test } from 'node:test'

// To this library and to keys/, Buffer is undefined. Node's internals and the dependencies still see
// it: Node loads the dependencies' Node builds, where a browser's bundler takes their browser builds.
const buffer = globalThis.Buffer
Object.defineProperty(globalThis, 'Buffer', { configurable: true, get: () => (/\(node:|at node:|\/node_modules\//.test(new Error().stack?.split('\n')[2] ?? '') ? buffer : undefined) })
const { newKey } = await import('@foundationforest/keys')
const { addItems, giveNotes, keysOf, knockMembers, listKnock, listKnocks, messageItem, openKnock, openNote, profileAt, profileEntry, startItem, write } = await import('./lib.ts')
const { FOLDER, OTHER_FOLDER, STUDENT, asPhone, asStudent, listed, main, other, profile, student } = await import('./fixtures.ts')
const { startHost } = await import('./helpers.ts')

test('with no Buffer, a conversation starts at a host, knocks its members, and opens through its knock', async () => {
  assert.equal(typeof Buffer, 'undefined')
  const h = await startHost()
  try {
    const now = Date.now()
    const conversations = ['read-conversations', 'write-conversations'] as const
    const tutor = profile(await giveNotes(main.secret, { hosts: [h.url], knock: await listKnock(main.secret, 1), keys: [listed([...conversations])] }), now)
    const pupil = profileEntry(other, await giveNotes(other.secret, { hosts: [h.url], knock: await listKnock(other.secret, 1), keys: [listed([...conversations], student, STUDENT)] }), now)
    await write([h.url], [tutor, pupil])
    const K = newKey()
    await addItems(h.url, [await startItem(asPhone, K, h.url, [FOLDER, OTHER_FOLDER], now), await messageItem(asPhone, K, { text: 'hello' }, now)])
    assert.ok((await knockMembers(K, h.url, [tutor, pupil])).every((m) => m.outcomes[0]!.results[0]!.ok))
    const [row] = (await listKnocks(h.url, asStudent, now)).rows
    assert.ok(row?.kind === 'knock')
    const { knockKeys } = await openNote(student, keysOf(pupil.fields.body).find((k) => k.id === STUDENT)!.note!)
    const opened = await openKnock(row, knockKeys, { profileOf: profileAt([h.url], now) })
    assert.deepEqual(opened.view.items.map((r) => r.opened.kind), ['start', 'message'])
  } finally {
    await h.close()
  }
})
