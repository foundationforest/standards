// Which entry counts: the view's seven rules, each tried, and the view as a function of the set.

import assert from 'node:assert/strict'
import { test } from 'node:test'
import { sign } from '@foundationforest/keys'
import { type Fields, entry, signEntry } from '../src/entry.ts'
import { liveContent, viewFolder } from '../src/view.ts'
import { b64u } from '../src/bytes.ts'
import { FOLDER, LAPTOP, MINUTE, T0, asLaptop, asPhone, laptop, listed, listingBody, main, phone, profile, profileBody } from './fixtures.ts'

const p0 = profile(profileBody('calculus', { keys: [listed(['write']), listed(['write'], laptop, LAPTOP)] }), T0)

test('rule 1: an entry dated more than ten minutes ahead of the clock is held back', () => {
  const soon = entry(asPhone, 'listing/a', listingBody('a'), T0 + 10 * MINUTE)
  const late = entry(asPhone, 'listing/b', listingBody('b'), T0 + 10 * MINUTE + 1)
  const v = viewFolder(FOLDER, [p0, soon, late], T0)
  assert.equal(v.current.get('listing/a')?.id, soon.id)
  assert.equal(v.ignored.get(late.id), 'future')
  assert.equal(viewFolder(FOLDER, [p0, soon, late], T0 + MINUTE).current.get('listing/b')?.id, late.id, 'it counts once the clock catches up')
})

test('rule 2: the current profile entry is the newest the main key signed; one it did not sign is nothing', () => {
  const p1 = profile(profileBody('algebra', { keys: [listed(['write'])] }), T0 + 1)
  // Another main key signs a newer profile entry that names this folder's main key.
  const fields: Fields = { v: 1, folder: FOLDER, path: 'profile', time: T0 + 2, main: b64u.encode(main.publicKey), body: profileBody('forged') }
  const forged = signEntry(fields, new Uint8Array(0), () => new Uint8Array(49_856))
  const v = viewFolder(FOLDER, [forged, p1, p0], T0 + MINUTE)
  assert.equal(v.profile?.id, p1.id)
  assert.equal(v.ignored.get(forged.id), 'signature')
  assert.equal(v.ignored.get(p0.id), 'older')
  assert.equal(viewFolder(FOLDER, [p0], T0).profile?.id, p0.id)
})

test('rule 3: only a listed key with write counts, and an ended one only up to its end', () => {
  const p = profile(profileBody('calculus', { keys: [{ ...listed(['write']), end: T0 + 5 }, listed(['read'], laptop, LAPTOP)] }), T0 + 10)
  const before = entry(asPhone, 'listing/a', listingBody('a'), T0 + 5)
  const after = entry(asPhone, 'listing/b', listingBody('b'), T0 + 6)
  const reader = entry(asLaptop, 'listing/c', listingBody('c'), T0)
  // The phone's key signs an entry that names the laptop's id.
  const claimed = signEntry({ ...entry(asLaptop, 'listing/d', listingBody('d'), T0).fields }, new Uint8Array(0), (bytes) => sign(phone, bytes))
  const v = viewFolder(FOLDER, [p, before, after, reader, claimed], T0 + MINUTE)
  assert.equal(v.current.get('listing/a')?.id, before.id, 'dated at its end: it stays')
  assert.equal(v.ignored.get(after.id), 'unlisted', 'dated after its end')
  assert.equal(v.ignored.get(reader.id), 'unlisted', 'read is not write')
  assert.equal(v.ignored.get(claimed.id), 'unlisted', 'the laptop cannot write; the id names whose signature is checked')
  const p2 = profile(profileBody('calculus', { keys: [listed(['write']), listed(['write'], laptop, LAPTOP)] }), T0 + 20)
  assert.equal(viewFolder(FOLDER, [p2, claimed], T0 + MINUTE).ignored.get(claimed.id), 'signature')
})

test('rules 4 and 5: the newest at each path is current, by time and then the larger id; a delete stays current', () => {
  const a = entry(asPhone, 'listing/a', listingBody('one'), T0 + 1)
  const b = entry(asLaptop, 'listing/a', listingBody('two'), T0 + 1)
  const [low, high] = a.id < b.id ? [a, b] : [b, a]
  const v = viewFolder(FOLDER, [p0, a, b], T0 + MINUTE)
  assert.equal(v.current.get('listing/a')?.id, high.id)
  assert.equal(v.ignored.get(low.id), 'older')
  const del = entry(asPhone, 'listing/a', null, T0 + 2)
  const w = viewFolder(FOLDER, [p0, a, b, del], T0 + MINUTE)
  assert.equal(w.current.get('listing/a')?.id, del.id)
  assert.equal(liveContent(w).has('listing/a'), false)
  assert.deepEqual([...liveContent(w).keys()], ['profile'])
})

test('rule 6: a delete at profile deletes the folder', () => {
  const a = entry(asPhone, 'listing/a', listingBody('a'), T0 + 1)
  const del = profile(null, T0 + 2)
  const v = viewFolder(FOLDER, [p0, a, del], T0 + MINUTE)
  assert.equal(v.profile?.id, del.id)
  assert.equal(v.ignored.get(a.id), 'deleted')
  assert.deepEqual([...v.current.keys()], ['profile'])
  assert.deepEqual(v.hosts, [])
})

test('rule 7: nothing dated before start counts', () => {
  const old = entry(asPhone, 'listing/a', listingBody('a'), T0 + 1)
  const fresh = entry(asPhone, 'listing/b', listingBody('b'), T0 + 3)
  const p = profile(profileBody('calculus', { keys: [listed(['write'])], extra: { start: T0 + 2 } }), T0 + 2)
  const v = viewFolder(FOLDER, [p0, p, old, fresh], T0 + MINUTE)
  assert.equal(v.ignored.get(old.id), 'started')
  assert.equal(v.current.get('listing/b')?.id, fresh.id)
})

test('the view is a function of the set: any order, any repeats, the same view', () => {
  const es = [p0, entry(asPhone, 'listing/a', listingBody('a'), T0 + 1), entry(asLaptop, 'listing/a', listingBody('b'), T0 + 1), entry(asPhone, 'listing/b', null, T0 + 2)]
  const ids = (list: typeof es) => [...viewFolder(FOLDER, list, T0 + MINUTE).current.values()].map((e) => e.id).sort()
  assert.deepEqual(ids([...es].reverse()), ids(es))
  assert.deepEqual(ids([...es, ...es]), ids(es))
})
