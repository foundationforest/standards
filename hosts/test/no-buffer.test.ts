// The library as a browser runs it: with no Buffer. Node's global is taken away before the library
// loads; then a folder goes to two real hosts and is read back, a locked entry among it.

import assert from 'node:assert/strict'
import { test } from 'node:test'

// To this library and to keys/, Buffer is undefined. Node's internals and the dependencies still see
// it: Node loads the dependencies' Node builds, where a browser's bundler takes their browser builds.
const buffer = globalThis.Buffer
Object.defineProperty(globalThis, 'Buffer', { configurable: true, get: () => (/\(node:|at node:|\/node_modules\//.test(new Error().stack?.split('\n')[2] ?? '') ? buffer : undefined) })
const { folderKey } = await import('@foundationforest/keys')
const { readAll, readFolder, write } = await import('../src/client.ts')
const { entry } = await import('../src/entry.ts')
const { lockedEntry, openEntry } = await import('../src/locked.ts')
const { giveNotes, openNote } = await import('../src/notes.ts')
const { keysOf } = await import('../src/profile.ts')
const { FOLDER, PHONE, T0, asPhone, listed, listingBody, main, phone, profile, profileBody } = await import('./fixtures.ts')
const { startHost } = await import('./helpers.ts')

test('with no Buffer, a folder goes to two hosts and reads back whole, and its locked entry opens', async () => {
  assert.equal(typeof Buffer, 'undefined')
  const [h1, h2] = await Promise.all([startHost({ now: () => T0 }), startHost({ now: () => T0 })])
  try {
    const urls = [h1.url, h2.url]
    const p = profile(await giveNotes(main.secret, profileBody('calculus', { hosts: urls, keys: [listed(['read', 'write'])], extra: { folderKey: 1 } })), T0)
    const locked = await lockedEntry(asPhone, 'notes/a', { text: 'a' }, T0, { count: 1, key: await folderKey(main.secret, 1) })
    for (const outcome of await write(urls, [p, entry(asPhone, 'listing/maths', listingBody('30'), T0), locked])) assert.ok(outcome.status === 200 && outcome.results.every((r) => r.ok), JSON.stringify(outcome))
    const v = await readFolder([h1.url], FOLDER, T0)
    assert.deepEqual(v.failed, [])
    assert.deepEqual([...v.current.keys()].sort(), ['listing/maths', 'notes/a', 'profile'])
    const { folderKeys } = await openNote(phone, keysOf(v.profile!.fields.body).find((k) => k.id === PHONE)!.note!)
    assert.deepEqual((await openEntry(v.current.get('notes/a')!, folderKeys)).body, { text: 'a' })
    assert.equal((await readAll(h2.url)).entries.length, 3)
  } finally {
    await Promise.all([h1.close(), h2.close()])
  }
})
