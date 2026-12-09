// The profile entry: its body's rules, updates that only go one way, and why that is enough: two
// profile entries made apart always merge into one every host takes, a host that missed an update
// takes the next, a delete that crosses an update has a way out that brings every host to the
// same folder, and so has a host that missed a delete.

import assert from 'node:assert/strict'
import { test } from 'node:test'
import { type Body, type Entry, type Fields, entry, signEntry } from '../src/entry.ts'
import { checkProfileBody, checkUpdate, keysOf } from '../src/profile.ts'
import { endKey, listKnock, mergeProfiles } from '../src/notes.ts'
import { FOLDER, HOST, LAPTOP, MINUTE, PHONE, T0, asPhone, laptop, listed, listingBody, main, profile, profileBody } from './fixtures.ts'
import { give, taken } from './helpers.ts'
import { TestHost } from '../src/test-host.ts'
import { viewFolder } from '../src/view.ts'

const code = (f: () => unknown) => {
  try {
    f()
  } catch (err) {
    return (err as { code?: string }).code
  }
  return 'ok'
}

/** A profile entry's fields as an Entry, unsigned: checkUpdate reads only the fields. */
const fieldsOnly = (body: Body | null, time: number): Entry => {
  const fields: Fields = { v: 1, folder: FOLDER, path: 'profile', time, ...(body && { body }) }
  return signEntry(fields, new Uint8Array(0), () => new Uint8Array(1))
}

test("the profile entry's body: each rule a host checks", () => {
  const ok: Body = profileBody('x', { keys: [listed(['read', 'write'])] })
  const key = listed(['write'])
  const bad: Array<[string, Body]> = [
    ['no hosts', { ...ok, hosts: [] }],
    ['nine hosts', { ...ok, hosts: Array.from({ length: 9 }, (_, i) => `https://h${i}.example`) }],
    ['a host that is not an origin', { ...ok, hosts: ['https://host.example/path'] }],
    ['http off loopback', { ...ok, hosts: ['http://host.example'] }],
    ['a host twice', { ...ok, hosts: [HOST, HOST] }],
    ['a label that is not text', { ...ok, label: 1 }],
    ['knock with no count', { ...ok, knock: {} }],
    ['knock with a field nobody knows', { ...ok, knock: { count: 1, extra: 1 } }],
    ['a knock key of the wrong size', { ...ok, knock: { count: 1, key: 'AAAA' } }],
    ['a folder key count of 0', { ...ok, folderKey: 0 }],
    ['start after the entry', { ...ok, start: T0 + 1 }],
    ['keys not a list', { ...ok, keys: {} }],
    ['a key id that is not one', { ...ok, keys: [{ ...key, id: 'x' }] }],
    ['a key listed twice', { ...ok, keys: [key, key] }],
    ['a signing key of the wrong size', { ...ok, keys: [{ ...key, signing: key.encryption! }] }],
    ['an encryption key of the wrong size', { ...ok, keys: [{ ...key, encryption: key.signing }] }],
    ['rights not text', { ...ok, keys: [{ ...key, rights: [1] }] }],
    ['an end after the entry', { ...ok, keys: [{ ...key, end: T0 + 1 }] }],
    ['a live key with no encryption key', { ...ok, keys: [{ id: key.id, signing: key.signing, rights: ['write'] }] }],
    ['a key with a field this code does not know', { ...ok, keys: [{ ...key, limit: 3 }] }],
  ]
  assert.equal(code(() => checkProfileBody(ok, T0)), 'ok')
  for (const [why, body] of bad) assert.equal(code(() => checkProfileBody(body, T0)), 'profile', why)
  // An ended key may drop its encryption key and note; a right nobody knows grants nothing but is no error.
  const { encryption: _, ...endedKey } = key
  assert.equal(code(() => checkProfileBody({ ...ok, keys: [{ ...endedKey, end: T0, rights: ['write', 'fly'] }] }, T0)), 'ok')
  // The standard names no profile id: a field by that name is a market's, and any value passes.
  assert.equal(code(() => checkProfileBody({ ...ok, profileId: 'abc' }, T0)), 'ok')
})

test('updates go one way: each backward step is refused, each forward one taken', () => {
  const phone = listed(['read', 'write'])
  const held = fieldsOnly(profileBody('x', { keys: [phone], extra: { start: T0, folderKey: 2, knock: { count: 2 } } }), T0 + 10)
  const next = (keys: Body[], extra: Body = {}) => fieldsOnly(profileBody('x', { keys: keys as never, extra: { start: T0, folderKey: 2, knock: { count: 2 }, ...extra } }), T0 + 20)
  const cases: Array<[string, Entry, string]> = [
    ['the same', next([phone]), 'ok'],
    ['a key no longer listed', next([]), 'backward'],
    ['a key with another signing key', next([{ ...phone, signing: listed(['write'], laptop, LAPTOP).signing }]), 'backward'],
    ['a key with another encryption key', next([{ ...phone, encryption: listed(['write'], laptop, LAPTOP).encryption! }]), 'backward'],
    ['a key ended, its encryption key gone', next([{ id: phone.id, signing: phone.signing, rights: phone.rights, end: T0 + 15 }]), 'ok'],
    ['a right taken away', next([{ ...phone, rights: ['write'] }]), 'backward'],
    ['a right added', next([{ ...phone, rights: ['read', 'write', 'read-conversations'] }]), 'ok'],
    ['a key added', next([phone, listed(['write'], laptop, LAPTOP)]), 'ok'],
    ['a key ended', next([{ ...phone, end: T0 + 15 }]), 'ok'],
    ['start earlier', next([phone], { start: T0 - 1 }), 'backward'],
    ['start later', next([phone], { start: T0 + 5 }), 'ok'],
    ['no start', fieldsOnly(profileBody('x', { keys: [phone], extra: { folderKey: 2, knock: { count: 2 } } }), T0 + 20), 'backward'],
    ['the folder key count down', next([phone], { folderKey: 1 }), 'backward'],
    ['the folder key count up', next([phone], { folderKey: 3 }), 'ok'],
    ['the knock count down', next([phone], { knock: { count: 1 } }), 'backward'],
    ['knocks stopped at the next count', next([phone], { knock: { count: 3 } }), 'ok'],
    ['a delete', fieldsOnly(null, T0 + 20), 'ok'],
  ]
  for (const [why, n, expected] of cases) assert.equal(code(() => checkUpdate(held, n)), expected, why)
  // An ended key stays ended, at the same time or earlier.
  const ended = fieldsOnly(profileBody('x', { keys: [{ ...phone, end: T0 + 5 }] }), T0 + 10)
  const later = (k: Body) => fieldsOnly(profileBody('x', { keys: [k as never] }), T0 + 20)
  assert.equal(code(() => checkUpdate(ended, later(phone))), 'backward', 'live again')
  assert.equal(code(() => checkUpdate(ended, later({ ...phone, end: T0 + 6 }))), 'backward', 'ended later')
  assert.equal(code(() => checkUpdate(ended, later({ ...phone, end: T0 + 5 }))), 'ok')
  assert.equal(code(() => checkUpdate(ended, later({ ...phone, end: T0 + 4 }))), 'ok', 'ended earlier')
  // After a delete, only a profile entry that starts after the delete, or another delete.
  const del = fieldsOnly(null, T0 + 10)
  assert.equal(code(() => checkUpdate(del, later(phone))), 'backward')
  assert.equal(code(() => checkUpdate(del, fieldsOnly(profileBody('x', { keys: [phone], extra: { start: T0 + 10 } }), T0 + 20))), 'backward', 'at the delete')
  assert.equal(code(() => checkUpdate(del, fieldsOnly(profileBody('x', { keys: [phone], extra: { start: T0 + 11 } }), T0 + 20))), 'ok')
  assert.equal(code(() => checkUpdate(del, fieldsOnly(null, T0 + 20))), 'ok')
})

test('two profile entries made apart merge into one every host takes; a host that missed both takes it', async () => {
  const [h1, h2, h3] = [1, 2, 3].map(() => new TestHost({ now: () => T0 + MINUTE, origin: HOST }))
  const p0 = profile(profileBody('calculus', { keys: [listed(['read', 'write'])], extra: { folderKey: 1 } }), T0)
  for (const h of [h1!, h2!, h3!]) await taken(h, p0)
  // One device adds the laptop; another, apart, ends the phone's key, and so moves on to folder key 2.
  const a = profile(profileBody('calculus', { keys: [listed(['read', 'write']), listed(['read', 'write'], laptop, LAPTOP)], extra: { folderKey: 1 } }), T0 + 1)
  const b = profile(await endKey(main.secret, p0.fields.body!, PHONE, T0 + 2), T0 + 2)
  await taken(h1!, a)
  await taken(h2!, b)
  assert.deepEqual(await give(h1!, b), ['backward'], 'b lists no laptop')
  assert.deepEqual(await give(h2!, a), ['older'])
  const merged = profile(await mergeProfiles(main.secret, a, b), T0 + 3)
  for (const h of [h1!, h2!, h3!]) await taken(h, merged)
  const keys = keysOf(merged.fields.body)
  assert.deepEqual(keys.map((k) => [k.id, k.end, k.encryption !== undefined]), [[PHONE, T0 + 2, false], [LAPTOP, undefined, true]])
  assert.equal(merged.fields.body!.folderKey, 2, 'the phone never held folder key 2')
  for (const h of [h1!, h2!, h3!]) assert.equal(h.view(FOLDER).profile?.id, merged.id)
})

test('two profile entries that list one id with other public keys do not merge', async () => {
  const p0 = fieldsOnly(profileBody('calculus', { keys: [listed(['write'])] }), T0)
  const laptopKeys = listed(['write'], laptop, LAPTOP)
  for (const [what, swapped] of [
    ['signing', { ...listed(['write']), signing: laptopKeys.signing }],
    ['encryption', { ...listed(['write']), encryption: laptopKeys.encryption }],
  ] as const) {
    const other = fieldsOnly(profileBody('calculus', { keys: [swapped] }), T0 + 1)
    await assert.rejects(mergeProfiles(main.secret, p0, other), new RegExp(`two different ${what} keys`), what)
  }
})

test('ending a key with read-conversations moves the knock count on, whether or not the folder takes knocks now', async () => {
  const rights = ['read-conversations'] as const
  const takes = profileBody('x', { keys: [listed([...rights])], extra: { knock: (await listKnock(main.secret, 2)) as Body } })
  const stopped = profileBody('x', { keys: [listed([...rights])], extra: { knock: { count: 2 } } })
  const movedOn = await endKey(main.secret, takes, PHONE, T0)
  assert.deepEqual(movedOn.knock, await listKnock(main.secret, 3))
  // Stopped: the next count, still with no key, so the ended key's secret 2 opens no later knock.
  assert.deepEqual((await endKey(main.secret, stopped, PHONE, T0)).knock, { count: 3 })
  // Each of two devices ends the other's key, and each moves on to count 3, handing its secret to the
  // key it kept: the merge ends both, so it moves on again.
  const both = { ...stopped, keys: [listed([...rights]), listed([...rights], laptop, LAPTOP)] as Body[] }
  const a = fieldsOnly(await endKey(main.secret, both, PHONE, T0 + 1), T0 + 1)
  const b = fieldsOnly(await endKey(main.secret, both, LAPTOP, T0 + 2), T0 + 2)
  assert.deepEqual((await mergeProfiles(main.secret, a, b)).knock, { count: 4 })
})

test('a merge that ends a key which held the current folder key, in either entry, moves on', async () => {
  const p0 = profile(profileBody('calculus', { keys: [listed(['read', 'write']), listed(['read', 'write'], laptop, LAPTOP)], extra: { folderKey: 1 } }), T0)
  // Each device ends the other's key, and moves on to folder key 2, handing it to the key it kept.
  const a = fieldsOnly(await endKey(main.secret, p0.fields.body!, PHONE, T0 + 1), T0 + 1)
  const b = fieldsOnly(await endKey(main.secret, p0.fields.body!, LAPTOP, T0 + 2), T0 + 2)
  assert.equal(a.fields.body!.folderKey, 2)
  assert.equal(b.fields.body!.folderKey, 2)
  const merged = await mergeProfiles(main.secret, a, b)
  assert.equal(merged.folderKey, 3, 'each ended key was handed folder key 2 by the other entry')
  assert.equal(keysOf(merged).every((k) => k.end !== undefined && k.note === undefined), true)
  assert.equal(code(() => checkUpdate(a, fieldsOnly(merged, T0 + 3))), 'ok')
  assert.equal(code(() => checkUpdate(b, fieldsOnly(merged, T0 + 3))), 'ok')
})

test('a delete and an update cross, and two hosts disagree; a newer delete, or a profile entry that starts later, brings them to the same folder', async () => {
  const start = () => {
    const hosts = [new TestHost({ now: () => T0 + MINUTE, origin: HOST }), new TestHost({ now: () => T0 + MINUTE, origin: HOST })] as const
    return hosts
  }
  const p0 = profile(profileBody('calculus', { keys: [listed(['write'])] }), T0)
  const listing = entry(asPhone, 'listing/maths', listingBody('30'), T0)
  // One device deletes the folder; another, not knowing, updates it a moment later.
  const del = profile(null, T0 + 1)
  const update = profile(profileBody('algebra', { keys: [listed(['write'])] }), T0 + 2)
  const disagree = async () => {
    const [h1, h2] = start()
    await taken(h1, p0, listing)
    await taken(h2, p0, listing)
    assert.deepEqual(await give(h1, del, update), ['ok', 'backward'], 'after the delete, the update does not start after it')
    assert.deepEqual(await give(h2, update, del), ['ok', 'older'], 'the delete is older than the update')
    assert.equal(h1.view(FOLDER).profile?.id, del.id)
    assert.equal(h2.view(FOLDER).profile?.id, update.id)
    return [h1, h2] as const
  }
  const same = (h1: TestHost, h2: TestHost) => assert.deepEqual(h1.held(FOLDER).map((e) => e.id).sort(), h2.held(FOLDER).map((e) => e.id).sort())

  // A newer delete: every host takes it, and the folder is deleted everywhere.
  {
    const [h1, h2] = await disagree()
    const again = profile(null, T0 + 3)
    for (const h of [h1, h2]) await taken(h, again)
    same(h1, h2)
    assert.deepEqual(h1.held(FOLDER).map((e) => e.id), [again.id])
  }
  // A profile entry that starts after the delete, and keeps what the update listed: every host takes it.
  {
    const [h1, h2] = await disagree()
    const restart = profile(profileBody('algebra', { keys: [listed(['write'])], extra: { start: T0 + 3 } }), T0 + 3)
    for (const h of [h1, h2]) await taken(h, restart)
    same(h1, h2)
    assert.deepEqual(h2.held(FOLDER).map((e) => e.id), [restart.id], 'the listing, dated before the start, is dropped')
  }
})

test('a host that missed a delete refuses the start after it, until it is sent a delete dated before that start', async () => {
  const there = new TestHost({ now: () => T0 + MINUTE, origin: HOST })
  const missed = new TestHost({ now: () => T0 + MINUTE, origin: HOST })
  // The folder is deleted, then started again with another key: the phone's is no longer listed.
  const p0 = profile(profileBody('calculus', { keys: [listed(['write'])] }), T0)
  const del = profile(null, T0 + 10)
  const restart = profile(profileBody('algebra', { keys: [listed(['write'], laptop, LAPTOP)], extra: { start: T0 + 20 } }), T0 + 20)
  await taken(there, p0, del, restart)
  // One host never saw the delete: it still has the profile entry from before it.
  await taken(missed, p0)
  assert.deepEqual(await give(missed, restart), ['backward'])
  // The delete is gone from the app's copies: it signs one dated after what that host has and
  // before the start, and sends it first.
  const between = profile(null, T0 + 15)
  assert.deepEqual(await give(missed, between, restart), ['ok', 'ok'])
  assert.equal(missed.view(FOLDER).profile?.id, restart.id)
  // It changes nothing where the start already is, nor for a reader that has all of them.
  assert.deepEqual(await give(there, between), ['older'])
  assert.equal(viewFolder(FOLDER, [p0, between, restart], T0 + MINUTE).profile?.id, restart.id)
  // A delete dated at the start, or at or before what the host has, does not do it.
  const late = new TestHost({ now: () => T0 + MINUTE, origin: HOST })
  await taken(late, p0)
  assert.deepEqual(await give(late, profile(null, T0 + 20), restart), ['ok', 'backward'], 'dated at the start')
  const early = new TestHost({ now: () => T0 + MINUTE, origin: HOST })
  await taken(early, p0)
  assert.equal((await give(early, profile(null, T0 - 1)))[0], 'older', 'dated before what the host has')
})
