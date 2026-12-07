// Knocks and flags at a host (README.md, Knocks and flags): which knocks a host takes and keeps, how
// a folder's list gives them, who may list and remove them, and what opening one checks. Each test
// runs its own loopback host.

import assert from 'node:assert/strict'
import { type TestContext, test } from 'node:test'
import { type AccessKey, accessKey, mainKey, newKey, sign } from '@foundationforest/keys'
import { base58 } from '../src/bytes.ts'
import { type KnockRow, addItems, leaveKnocks, listKnocks, openKnock, profileAt, raiseFlags, removeKnock, write } from '../src/client.ts'
import { knockIdOf, startItem } from '../src/conversations.ts'
import { type Body, type Entry, type Writer, folderIdOf, profileEntry } from '../src/entry.ts'
import { HostError } from '../src/fail.ts'
import { type Knock, flagsFor, knock, listRequest, removeRequest, unlockKnock } from '../src/knocks.ts'
import { endKey, giveNotes, listKey, listKnock, openNote } from '../src/notes.ts'
import { type Right } from '../src/profile.ts'
import { signText } from '../src/signed.ts'
import { FOLDER, HOST_B, LAPTOP, MINUTE, OTHER_FOLDER, PHONE, STUDENT, asLaptop, asPhone, asStudent, laptop, main, other, phone, student } from './fixtures.ts'
import { startHost } from './helpers.ts'

const ALL: Right[] = ['write-conversations', 'read-conversations']
type Main = Awaited<ReturnType<typeof mainKey>>

async function host(t: TestContext) {
  const h = await startHost()
  t.after(() => h.close())
  return h
}

/** A folder's profile entry, its notes given, written to `at`; it must be taken. */
async function put(m: Main, body: Body, at: string, time = Date.now()): Promise<Entry> {
  const e = profileEntry(m, await giveNotes(m.secret, body), time)
  const [out] = await write([at], [e])
  assert.equal(out!.results[0]!.ok, true, out!.results[0]!.error)
  return e
}

/** The keys a profile entry lists, for a body: each key, id and rights. */
const keys = (...listed: Array<[Pick<AccessKey, 'signing' | 'small' | 'encryption'>, string, Right[]]>) => listed.map(([k, id, rights]) => listKey(k, id, rights)) as unknown as Body[]

/** A knock left at a host: `ok`, the host's message, or the code it refused it with. */
async function leave(at: string, k: Knock): Promise<string> {
  const r = (await leaveKnocks([at], [k]))[0]!.results[0]!
  return r.ok ? (r.message ?? 'ok') : r.error!
}

/** What a list request gets: the rows, or the code a host refused it with. */
const listed = (at: string, writer: Writer, time = Date.now(), after?: number) =>
  listKnocks(at, listRequest(writer, time), { ...(after !== undefined && { after }) }).then(
    (page) => page,
    (err: HostError) => err.code,
  )
const idOf = (r: KnockRow) => (r.kind === 'knock' ? r.knock.fields.knock : r.id)
const noteOf = async (e: Entry, id: string, key: Pick<AccessKey, 'private'>) =>
  (await openNote(key as { private: { encryption: Uint8Array } }, (e.fields.body!.keys as Array<{ id: string; note: string }>).find((k) => k.id === id)!.note)).knockKeys

test('a host takes a knock only for a folder whose profile entry there names it and lists a knock key, at its count, and keeps the first with an id', async (t) => {
  const h = await host(t)
  const K = newKey()
  const now = Date.now()
  const first = await put(other, { hosts: [HOST_B], knock: (await listKnock(other.secret, 1)) as Body, keys: keys([student, STUDENT, ALL]) }, h.url, now)
  assert.equal(await leave(h.url, await knock(asPhone, K, h.url, first, now)), 'elsewhere', 'its profile entry here names another host')
  await put(other, { hosts: [h.url], knock: { count: 1 }, keys: keys([student, STUDENT, ALL]) }, h.url, now + 1)
  assert.equal(await leave(h.url, await knock(asPhone, K, h.url, first, now)), 'closed', 'its profile entry here lists no knock key')
  const second = await put(other, { hosts: [h.url], knock: (await listKnock(other.secret, 2)) as Body, keys: keys([student, STUDENT, ALL]) }, h.url, now + 2)
  assert.equal(await leave(h.url, await knock(asPhone, K, h.url, first, now)), 'count', 'locked to knock key 1, when the profile entry lists 2')
  const kept = await knock(asPhone, K, h.url, second, now)
  assert.equal(await leave(h.url, kept), 'ok')
  assert.equal(await leave(h.url, await knock(asPhone, K, h.url, second, now + 5)), 'already here', 'another knock with the same id')
  const page = await listed(h.url, asStudent)
  assert.ok(typeof page !== 'string')
  assert.deepEqual(page.rows.map((r) => r.kind === 'knock' && r.knock.bytes), [kept.bytes], 'the first is kept, never replaced')
  // A folder the host does not hold.
  const stranger = await mainKey(new Uint8Array(32).fill(9), 'tutoring/stranger')
  const unheld = profileEntry(stranger, { hosts: [h.url], knock: (await listKnock(stranger.secret, 1)) as Body }, now)
  assert.equal(await leave(h.url, await knock(asPhone, K, h.url, unheld, now)), 'elsewhere')
})

test('a removed knock stays closed: a knock or a flag with its id again is refused, and removing an id never held closes it too', async (t) => {
  const h = await host(t)
  const [K, K2] = [newKey(), newKey()]
  const sp = await put(other, { hosts: [h.url], knock: (await listKnock(other.secret, 1)) as Body, keys: keys([student, STUDENT, ALL]) }, h.url)
  const k = await knock(asPhone, K, h.url, sp, Date.now())
  assert.equal(await leave(h.url, k), 'ok')
  assert.equal((await removeKnock(h.url, removeRequest(asStudent, k.fields.knock, Date.now()))).ok, true)
  const page = await listed(h.url, asStudent)
  assert.ok(typeof page !== 'string' && page.rows.length === 0)
  assert.equal(await leave(h.url, k), 'closed')
  assert.equal((await raiseFlags([h.url], [{ to: OTHER_FOLDER, knock: k.fields.knock }]))[0]!.results[0]!.error, 'closed')
  // A member who leaves closes the conversation's knock at a host it never reached.
  assert.equal((await removeKnock(h.url, removeRequest(asStudent, await knockIdOf(K2, OTHER_FOLDER), Date.now()))).ok, true)
  assert.equal(await leave(h.url, await knock(asPhone, K2, h.url, sp, Date.now())), 'closed')
})

test('a list or remove request counts only from a key the profile entry lists with read-conversations, not ended, signed within ten minutes either way', async (t) => {
  const h = await host(t)
  const now = Date.now()
  const [WRITES, ENDED] = ['6'.repeat(32), '7'.repeat(32)]
  const [writes, ended] = await Promise.all([accessKey(other.secret, WRITES), accessKey(other.secret, ENDED)])
  const live = await giveNotes(other.secret, { hosts: [h.url], knock: (await listKnock(other.secret, 1)) as Body, keys: keys([student, STUDENT, ALL], [writes, WRITES, ['write-conversations']], [ended, ENDED, ALL]) })
  const sp = profileEntry(other, await endKey(other.secret, live, ENDED, now - MINUTE), now - MINUTE)
  assert.equal((await write([h.url], [sp]))[0]!.results[0]!.ok, true)
  const as = (id: string, key: AccessKey): Writer => ({ folder: OTHER_FOLDER, id, key })
  assert.equal(typeof (await listed(h.url, asStudent, now - 9 * MINUTE)), 'object', 'nine minutes old')
  assert.equal(await listed(h.url, asStudent, now - 11 * MINUTE), 'time', 'eleven minutes old')
  assert.equal(await listed(h.url, asStudent, now + 11 * MINUTE), 'time', 'eleven minutes ahead')
  assert.equal(await listed(h.url, as(WRITES, writes)), 'unlisted', 'a key without read-conversations')
  assert.equal(await listed(h.url, as(ENDED, ended)), 'unlisted', 'an ended key')
  assert.equal(await listed(h.url, { folder: FOLDER, id: PHONE, key: phone }), 'elsewhere', 'a folder the host does not hold')
  const forged = signText({ v: 1, folder: OTHER_FOLDER, key: STUDENT, time: now, request: 'list' }, (bytes) => sign(writes, bytes))
  assert.equal(await listKnocks(h.url, forged).then(() => 'ok', (err: HostError) => err.code), 'signature')
  // A remove request is no list request, nor the other way.
  const remove = removeRequest(asStudent, base58.encode(new Uint8Array(32)), now)
  assert.equal(await listKnocks(h.url, remove).then(() => 'ok', (err: HostError) => err.code), 'shape')
  assert.equal((await removeKnock(h.url, listRequest(asStudent, now))).error, 'shape')
  assert.equal((await removeKnock(h.url, removeRequest(asStudent, base58.encode(new Uint8Array(32)), now - 11 * MINUTE))).error, 'time')
  assert.equal((await removeKnock(h.url, removeRequest(as(ENDED, ended), base58.encode(new Uint8Array(32)), now))).error, 'unlisted')
})

test("a delete at profile drops the folder's knocks; a start after it drops none; an id removed before stays closed", async (t) => {
  const h = await host(t)
  const [K1, K2] = [newKey(), newKey()]
  const body = async (count: number, start?: number) => ({ hosts: [h.url], ...(start && { start }), knock: (await listKnock(other.secret, count)) as Body, keys: keys([student, STUDENT, ALL]) })
  const sp = await put(other, await body(1), h.url)
  assert.equal(await leave(h.url, await knock(asPhone, K1, h.url, sp, Date.now())), 'ok')
  assert.equal(await leave(h.url, await knock(asPhone, K2, h.url, sp, Date.now())), 'ok')
  assert.equal((await removeKnock(h.url, removeRequest(asStudent, await knockIdOf(K2, OTHER_FOLDER), Date.now()))).ok, true)
  const deleted = Date.now()
  assert.equal((await write([h.url], [profileEntry(other, null, deleted)]))[0]!.results[0]!.ok, true)
  // Started again, past the knock key's count it used before.
  const again = await put(other, await body(2, deleted + 1), h.url, deleted + 1)
  const empty = await listed(h.url, asStudent)
  assert.ok(typeof empty !== 'string' && empty.rows.length === 0, 'a delete drops every knock')
  assert.equal(await leave(h.url, await knock(asPhone, K1, h.url, again, Date.now())), 'ok', 'dropped, not closed')
  assert.equal(await leave(h.url, await knock(asPhone, K2, h.url, again, Date.now())), 'closed', 'removed before the delete')
  await put(other, await body(2, Date.now()), h.url)
  const kept = await listed(h.url, asStudent)
  assert.ok(typeof kept !== 'string')
  assert.deepEqual(kept.rows.map(idOf), [await knockIdOf(K1, OTHER_FOLDER)], 'a later start drops no knock')
})

test('a knock comes whole once; after a flag, as its id and flag time only; from the start, whole once with its latest flag', async (t) => {
  const h = await host(t)
  const K = newKey()
  const sp = await put(other, { hosts: [h.url], knock: (await listKnock(other.secret, 1)) as Body, keys: keys([student, STUDENT, ALL]) }, h.url)
  const k = await knock(asPhone, K, h.url, sp, Date.now())
  await leave(h.url, k)
  const first = await listed(h.url, asStudent)
  assert.ok(typeof first !== 'string')
  assert.deepEqual(first.rows.map((r) => [r.kind, idOf(r), r.flag]), [['knock', k.fields.knock, undefined]])
  const flags = await flagsFor(K, [OTHER_FOLDER])
  assert.equal((await raiseFlags([h.url], flags))[0]!.results[0]!.ok, true)
  const flagged = await listed(h.url, asStudent, Date.now(), first.cursor)
  assert.ok(typeof flagged !== 'string')
  assert.deepEqual(flagged.rows.map((r) => [r.kind, idOf(r)]), [['flag', k.fields.knock]])
  await new Promise((resolve) => setTimeout(resolve, 2))
  await raiseFlags([h.url], flags)
  const again = await listed(h.url, asStudent, Date.now(), flagged.cursor)
  assert.ok(typeof again !== 'string' && again.rows.length === 1 && again.rows[0]!.flag! > flagged.rows[0]!.flag!)
  const whole = await listed(h.url, asStudent)
  assert.ok(typeof whole !== 'string')
  assert.deepEqual(whole.rows.map((r) => [r.kind, idOf(r), r.flag]), [['knock', k.fields.knock, again.rows[0]!.flag]])
  const none = await raiseFlags([h.url], [{ to: OTHER_FOLDER, knock: base58.encode(new Uint8Array(32)) }, { to: 'x', knock: k.fields.knock }])
  assert.deepEqual(none[0]!.results.map((r) => r.error), ['unknown', 'shape'])
})

test('a new access key opens every knock: its note holds every knock secret; an ended key opens only what it held', async (t) => {
  const h = await host(t)
  const [K1, K2] = [newKey(), newKey()]
  const tp1 = await put(main, { hosts: [h.url], knock: (await listKnock(main.secret, 1)) as Body, keys: keys([phone, PHONE, ALL]) }, h.url)
  const phoneSecrets = await noteOf(tp1, PHONE, phone)
  const k1 = await knock(asStudent, K1, h.url, tp1, Date.now())
  assert.equal(await leave(h.url, k1), 'ok')
  // The phone ends, which moves the folder to knock key 2; the laptop is listed, with every right.
  const end = Date.now()
  const moved = await endKey(main.secret, tp1.fields.body!, PHONE, end)
  const tp2 = await put(main, { ...moved, keys: [...(moved.keys as Body[]), ...keys([laptop, LAPTOP, ALL])] }, h.url, end + 1)
  assert.equal((tp2.fields.body!.knock as { count: number }).count, 2)
  const k2 = await knock(asStudent, K2, h.url, tp2, Date.now())
  assert.equal(await leave(h.url, k2), 'ok')
  const page = await listed(h.url, asLaptop)
  assert.ok(typeof page !== 'string' && page.rows.length === 2)
  const laptopSecrets = await noteOf(tp2, LAPTOP, laptop)
  assert.deepEqual([...laptopSecrets.keys()], [1, 2])
  for (const row of page.rows) assert.ok(row.kind === 'knock' && (await unlockKnock(row.knock, laptopSecrets)).fields.folder === OTHER_FOLDER)
  assert.equal((await unlockKnock(k1, phoneSecrets)).address.length > 0, true, 'the phone keeps what it could open')
  await assert.rejects(unlockKnock(k2, phoneSecrets), (err: HostError) => err.code === 'locked', 'and opens nothing new')
  assert.equal(await listed(h.url, asPhone), 'unlisted', 'nor lists the knocks')
})

test("opening a knock checks its sender as an item's writer is checked: a member, by a key listed with write-conversations, not ended when the host took the knock", async (t) => {
  const h = await host(t)
  const DESK = '9'.repeat(32)
  const desk = await accessKey(main.secret, DESK)
  const tutor = { hosts: [h.url], knock: (await listKnock(main.secret, 1)) as Body, keys: keys([phone, PHONE, ALL], [laptop, LAPTOP, ALL], [desk, DESK, ['write']]) }
  const tp = await put(main, tutor, h.url)
  const sp = await put(other, { hosts: [h.url], knock: (await listKnock(other.secret, 1)) as Body, keys: keys([student, STUDENT, ALL]) }, h.url)
  const stranger = await mainKey(new Uint8Array(32).fill(9), 'tutoring/stranger')
  const STRANGER = '8'.repeat(32)
  const strangerKey = await accessKey(stranger.secret, STRANGER)
  await put(stranger, { hosts: [h.url], keys: keys([strangerKey, STRANGER, ALL]) }, h.url)
  const asStranger: Writer = { folder: folderIdOf(stranger.publicKey), id: STRANGER, key: strangerKey }
  const studentSecrets = await noteOf(sp, STUDENT, student)
  /** A conversation the phone starts at the host, with these members. */
  const conversation = async (members: string[]) => {
    const K = newKey()
    assert.equal((await addItems(h.url, [await startItem(asPhone, K, members, Date.now())])).results[0]!.ok, true)
    return K
  }
  /** A knock from `writer` for the student's folder, left at the host, listed, and opened: `ok`, or the code it fails with. */
  const opened = async (writer: Writer, K: Uint8Array, before?: () => Promise<void>) => {
    const k = await knock(writer, K, h.url, sp, Date.now())
    await before?.()
    assert.equal(await leave(h.url, k), 'ok')
    const page = await listed(h.url, asStudent)
    assert.ok(typeof page !== 'string')
    const row = page.rows.find((r) => r.kind === 'knock' && r.knock.fields.knock === k.fields.knock)
    assert.ok(row?.kind === 'knock')
    return openKnock(row, studentSecrets, { profileOf: profileAt([h.url], Date.now()) }).then(
      (o) => (o.view.start ? 'ok' : 'no start'),
      (err: HostError) => err.code,
    )
  }
  const both = [FOLDER, OTHER_FOLDER]
  assert.equal(await opened(asPhone, await conversation(both)), 'ok')
  assert.equal(await opened({ folder: FOLDER, id: DESK, key: desk }, await conversation(both)), 'unlisted', 'a key without write-conversations')
  assert.equal(await opened(asStranger, await conversation(both)), 'locked', 'a sender who is no member')
  assert.equal(await opened(asPhone, await conversation([FOLDER])), 'locked', 'for a folder that is no member')
  // The laptop signs a knock, then ends, then the host takes the knock.
  const K = await conversation(both)
  const ending = async () => {
    const end = Date.now()
    await put(main, await endKey(main.secret, tp.fields.body!, LAPTOP, end), h.url, end)
    await new Promise((resolve) => setTimeout(resolve, 2))
  }
  assert.equal(await opened(asLaptop, K, ending), 'unlisted', 'a key that ended before the host took the knock')
})
