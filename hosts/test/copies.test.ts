// Copies of one entry from several hosts: they share its id, which covers the text and the locked
// bytes, but not the signature. A host can serve a real entry with a junk signature; a reader that
// took that copy for the entry would drop the honest copy from another host, and so hide a folder,
// hide an entry, or bring a deleted one back. A copy that does not check never stands in for one
// that does, in any order: in the view, and in readFolder across an honest host and a lying one.

import assert from 'node:assert/strict'
import { test } from 'node:test'
import { concat, u32 } from '../src/bytes.ts'
import { readFolder } from '../src/client.ts'
import { type Entry, entry, readEntry } from '../src/entry.ts'
import { liveContent, viewFolder } from '../src/view.ts'
import { FOLDER, T0, asPhone, listed, listingBody, profile, profileBody } from './fixtures.ts'
import { startHost, taken } from './helpers.ts'

/** The same entry, the same id, with a signature of zeros as long as its own. */
const junk = (e: Entry): Entry => readEntry(concat(e.signed, u32(e.signature.length), new Uint8Array(e.signature.length)))

const p = profile(profileBody('calculus', { keys: [listed(['write'])] }), T0)
const listing = entry(asPhone, 'listing/maths', listingBody('30'), T0 + 1)
const deleted = entry(asPhone, 'listing/maths', null, T0 + 2)
const other = entry(asPhone, 'listing/physics', listingBody('40'), T0 + 1)
const orders = <T>(a: T, b: T): Array<[string, T[]]> => [['the junk copy first', [a, b]], ['the junk copy last', [b, a]]]

test('the junk copies share the real ones’ ids, and do not check', () => {
  for (const e of [p, listing, deleted]) {
    assert.equal(junk(e).id, e.id)
    const alone = viewFolder(FOLDER, e === p ? [junk(p)] : [p, junk(e)], T0 + 10)
    assert.equal(alone.current.has(e.fields.path), false)
    assert.equal(alone.ignored.get(e.id), 'signature')
  }
})

test('a profile entry with a junk signature never hides the folder', () => {
  for (const [order, copies] of orders(junk(p), p)) {
    const v = viewFolder(FOLDER, [...copies, other], T0 + 10)
    assert.equal(v.profile, p, order)
    assert.equal(v.current.get('listing/physics'), other, order)
    assert.equal(v.ignored.size, 0, order)
  }
})

test('a listing with a junk signature never hides the listing', () => {
  for (const [order, copies] of orders(junk(listing), listing)) {
    const v = viewFolder(FOLDER, [p, ...copies], T0 + 10)
    assert.equal(v.current.get('listing/maths'), listing, order)
  }
})

test('a delete with a junk signature never brings the deleted listing back', () => {
  for (const [order, copies] of orders(junk(deleted), deleted)) {
    const v = viewFolder(FOLDER, [p, listing, ...copies], T0 + 10)
    assert.equal(v.current.get('listing/maths'), deleted, order)
    assert.equal(liveContent(v).has('listing/maths'), false, order)
    assert.equal(v.ignored.get(listing.id), 'older', order)
  }
})

test('readFolder across an honest host and one that serves junk signatures, in either order, gives the honest view', async () => {
  const [honest, lying] = await Promise.all([startHost({ now: () => T0 + 10 }), startHost({ now: () => T0 + 10 })])
  try {
    const named = profile(profileBody('calculus', { hosts: [honest.url, lying.url], keys: [listed(['write'])] }), T0)
    await taken(honest, named, listing, other)
    await taken(honest, deleted)
    // The lying host serves the profile entry, the delete and the other listing with junk
    // signatures, and the listing the delete replaced, real.
    const rows = [junk(named), listing, junk(deleted), junk(other)].map((e, i) => ({ seq: i + 1, entry: e }))
    ;(lying as unknown as { rows: typeof rows }).rows = rows
    const truth = viewFolder(FOLDER, [named, deleted, other], T0 + 10)
    for (const hosts of [[lying.url, honest.url], [honest.url, lying.url]]) {
      const v = await readFolder(hosts, FOLDER, T0 + 10)
      assert.deepEqual(v.failed, [])
      assert.equal(v.profile?.id, named.id, hosts.join(' then '))
      assert.deepEqual([...v.current.values()].map((e) => [e.id, e.fields.path]).sort(), [...truth.current.values()].map((e) => [e.id, e.fields.path]).sort(), hosts.join(' then '))
      assert.equal(liveContent(v).has('listing/maths'), false, hosts.join(' then '))
    }
  } finally {
    await Promise.all([honest.close(), lying.close()])
  }
})
