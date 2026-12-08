// Knocks and flags at a host (README.md, Knocks and flags): which knocks a host takes and keeps, how
// a folder's list gives them, who may list and remove them, and what opening one checks. Each test
// runs its own loopback hosts.

import assert from 'node:assert/strict'
import { type TestContext, test } from 'node:test'
import { type AccessKey, accessKey, lock, mainKey, newKey, sign } from '@foundationforest/keys'
import { b64u, base58, utf8 } from './lib.ts'
import { type Json, canonical } from './lib.ts'
import { type KnockRow, addItems, leaveKnocks, listKnocks, openKnock, profileAt, raiseFlags, readItems, removeKnock, write } from './lib.ts'
import { addressOf, knockIdOf, startItem } from './lib.ts'
import { type Body, type Entry, type Writer, profileEntry } from './lib.ts'
import { HostError } from './lib.ts'
import { type Knock, flagsFor, knock, listRequest, readKnock, removeRequest, unlockKnock } from './lib.ts'
import { endKey, giveNotes, listKey, listKnock, openNote } from './lib.ts'
import { type Right } from './lib.ts'
import { blocks, signText } from './lib.ts'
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
const keys = (...listed: Array<[Pick<AccessKey, 'signing' | 'encryption'>, string, Right[]]>) => listed.map(([k, id, rights]) => listKey(k, id, rights)) as unknown as Body[]

/** A knock left at a host: `ok`, the host's message, or the code it refused it with. */
async function leave(at: string, k: Knock): Promise<string> {
  const r = (await leaveKnocks([at], [k]))[0]!.results[0]!
  return r.ok ? (r.message ?? 'ok') : r.error!
}

/** What a list request gets: the rows, or the code a host refused it with. */
const listed = (at: string, writer: Writer, time = Date.now(), after?: number) =>
  listKnocks(at, writer, time, { ...(after !== undefined && { after }) }).then(
    (page) => page,
    (err: HostError) => err.code,
  )
/** A request posted to list, as it is: the host's status and code. */
const post = async (at: string, path: string, request: { bytes: Uint8Array }, query = '') => {
  const res = await fetch(`${at}${path}${query}`, { method: 'POST', body: new Blob([new Uint8Array(request.bytes)]) })
  return res.ok ? res : ((await res.json()) as { error: string }).error
}
const idOf = (r: KnockRow) => (r.kind === 'knock' ? r.knock.fields.knock : r.id)
const noteOf = async (e: Entry, id: string, key: Pick<AccessKey, 'private'>) =>
  (await openNote(key as { private: { encryption: Uint8Array } }, (e.fields.body!.keys as Array<{ id: string; note: string }>).find((k) => k.id === id)!.note)).knockKeys

test('a host takes a knock only for a folder whose profile entry there names it and lists a knock key, at its count, and keeps the first with an id', async (t) => {
  const h = await host(t)
  const K = newKey()
  const now = Date.now()
  const first = await put(other, { hosts: [HOST_B], knock: (await listKnock(other.secret, 1)) as Body, keys: keys([student, STUDENT, ALL]) }, h.url, now)
  assert.equal(await leave(h.url, await knock(K, h.url, first)), 'elsewhere', 'its profile entry here names another host')
  await put(other, { hosts: [h.url], knock: { count: 1 }, keys: keys([student, STUDENT, ALL]) }, h.url, now + 1)
  assert.equal(await leave(h.url, await knock(K, h.url, first)), 'closed', 'its profile entry here lists no knock key')
  const second = await put(other, { hosts: [h.url], knock: (await listKnock(other.secret, 2)) as Body, keys: keys([student, STUDENT, ALL]) }, h.url, now + 2)
  assert.equal(await leave(h.url, await knock(K, h.url, first)), 'count', 'locked to knock key 1, when the profile entry lists 2')
  const kept = await knock(K, h.url, second)
  assert.equal(await leave(h.url, kept), 'ok')
  assert.equal(await leave(h.url, await knock(K, h.url, second)), 'already here', 'another knock with the same id')
  const page = await listed(h.url, asStudent)
  assert.ok(typeof page !== 'string')
  assert.deepEqual(page.rows.map((r) => r.kind === 'knock' && r.knock.bytes), [kept.bytes], 'the first is kept, never replaced')
  // A folder the host does not hold.
  const stranger = await mainKey(new Uint8Array(32).fill(9), 'tutoring/stranger')
  const unheld = profileEntry(stranger, { hosts: [h.url], knock: (await listKnock(stranger.secret, 1)) as Body }, now)
  assert.equal(await leave(h.url, await knock(K, h.url, unheld)), 'elsewhere')
})

test('a removed knock stays closed: a knock or a flag with its id again is refused, and removing an id never held closes it too', async (t) => {
  const h = await host(t)
  const [K, K2] = [newKey(), newKey()]
  const sp = await put(other, { hosts: [h.url], knock: (await listKnock(other.secret, 1)) as Body, keys: keys([student, STUDENT, ALL]) }, h.url)
  const k = await knock(K, h.url, sp)
  assert.equal(await leave(h.url, k), 'ok')
  assert.equal((await removeKnock(h.url, removeRequest(asStudent, k.fields.knock, Date.now()))).ok, true)
  const page = await listed(h.url, asStudent)
  assert.ok(typeof page !== 'string' && page.rows.length === 0)
  assert.equal(await leave(h.url, k), 'closed')
  assert.equal((await raiseFlags([h.url], [{ to: OTHER_FOLDER, knock: k.fields.knock }]))[0]!.results[0]!.error, 'closed')
  // A member who leaves closes the conversation's knock at a host it never reached.
  assert.equal((await removeKnock(h.url, removeRequest(asStudent, await knockIdOf(K2, OTHER_FOLDER), Date.now()))).ok, true)
  assert.equal(await leave(h.url, await knock(K2, h.url, sp)), 'closed')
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
  const forged = signText({ v: 1, folder: OTHER_FOLDER, key: STUDENT, time: now, request: 'list', after: 0 }, (bytes) => sign(writes, bytes))
  assert.equal(await post(h.url, '/v1/knocks/list', forged), 'signature')
  // The cursor is part of what is signed: a list request gives one, a whole number from 0.
  const signedBy = (fields: { [key: string]: Json }) => signText({ v: 1, folder: OTHER_FOLDER, key: STUDENT, time: now, request: 'list', ...fields }, (bytes) => sign(student, bytes))
  const { after: _, ...noCursor } = signedBy({}).value
  assert.equal(await post(h.url, '/v1/knocks/list', signText(noCursor, (bytes) => sign(student, bytes))), 'shape', 'no cursor')
  assert.equal(await post(h.url, '/v1/knocks/list', signedBy({ after: -1 })), 'shape', 'a cursor below 0')
  assert.equal(await post(h.url, '/v1/knocks/list', signedBy({ v: 2, more: 1 })), 'version', 'the version is read first')
  // A remove request is no list request, nor the other way.
  const remove = removeRequest(asStudent, base58.encode(new Uint8Array(32)), now)
  assert.equal(await post(h.url, '/v1/knocks/list', remove), 'shape')
  assert.equal((await removeKnock(h.url, listRequest(asStudent, now))).error, 'shape')
  assert.equal((await removeKnock(h.url, removeRequest(asStudent, base58.encode(new Uint8Array(32)), now - 11 * MINUTE))).error, 'time')
  assert.equal((await removeKnock(h.url, removeRequest(as(ENDED, ended), base58.encode(new Uint8Array(32)), now))).error, 'unlisted')
})

test('the page a list request reads is the one its signed cursor asks for: a cursor in the URL changes nothing', async (t) => {
  const h = await host(t)
  const sp = await put(other, { hosts: [h.url], knock: (await listKnock(other.secret, 1)) as Body, keys: keys([student, STUDENT, ALL]) }, h.url)
  const [K1, K2] = [newKey(), newKey()]
  for (const K of [K1, K2]) assert.equal(await leave(h.url, await knock(K, h.url, sp)), 'ok')
  const first = await listed(h.url, asStudent)
  assert.ok(typeof first !== 'string' && first.rows.length === 2)
  /** The bytes of the page a list request reads, sent with a query in the URL. */
  const page = async (request: { bytes: Uint8Array }, query: string) => {
    const res = await post(h.url, '/v1/knocks/list', request, query)
    assert.ok(typeof res !== 'string', query)
    return (await res.arrayBuffer()).byteLength
  }
  const whole = await page(listRequest(asStudent, Date.now(), 0), '')
  const second = listRequest(asStudent, Date.now(), 1)
  assert.ok((await page(second, '')) < whole, 'after the first knock: the second alone')
  for (const query of ['?after=0', '?after=2']) assert.equal(await page(second, query), await page(second, ''), `whatever the URL says: ${query}`)
})

test("a folder that leaves a host takes its knocks with it, and lists and removes nothing there; one that comes back finds none; an id removed before stays closed", async (t) => {
  const h = await host(t)
  const [K1, K2] = [newKey(), newKey()]
  const knockKey = (await listKnock(other.secret, 1)) as Body
  const sp = await put(other, { hosts: [h.url], knock: knockKey, keys: keys([student, STUDENT, ALL]) }, h.url)
  assert.equal(await leave(h.url, await knock(K1, h.url, sp)), 'ok')
  assert.equal(await leave(h.url, await knock(K2, h.url, sp)), 'ok')
  assert.equal((await removeKnock(h.url, removeRequest(asStudent, await knockIdOf(K2, OTHER_FOLDER), Date.now()))).ok, true)
  await put(other, { hosts: [HOST_B], knock: knockKey, keys: keys([student, STUDENT, ALL]) }, h.url)
  assert.equal(await listed(h.url, asStudent), 'elsewhere', 'its profile entry here names another host')
  assert.equal((await removeKnock(h.url, removeRequest(asStudent, await knockIdOf(K1, OTHER_FOLDER), Date.now()))).error, 'elsewhere')
  const back = await put(other, { hosts: [h.url], knock: knockKey, keys: keys([student, STUDENT, ALL]) }, h.url)
  const empty = await listed(h.url, asStudent)
  assert.ok(typeof empty !== 'string' && empty.rows.length === 0, 'its knocks went when it left')
  assert.equal(await leave(h.url, await knock(K1, h.url, back)), 'ok', 'dropped, not closed')
  assert.equal(await leave(h.url, await knock(K2, h.url, back)), 'closed', 'removed before it left')
})

test("a delete at profile drops the folder's knocks; a start after it drops none; an id removed before stays closed", async (t) => {
  const h = await host(t)
  const [K1, K2] = [newKey(), newKey()]
  const body = async (count: number, start?: number) => ({ hosts: [h.url], ...(start && { start }), knock: (await listKnock(other.secret, count)) as Body, keys: keys([student, STUDENT, ALL]) })
  const sp = await put(other, await body(1), h.url)
  assert.equal(await leave(h.url, await knock(K1, h.url, sp)), 'ok')
  assert.equal(await leave(h.url, await knock(K2, h.url, sp)), 'ok')
  assert.equal((await removeKnock(h.url, removeRequest(asStudent, await knockIdOf(K2, OTHER_FOLDER), Date.now()))).ok, true)
  const deleted = Date.now()
  assert.equal((await write([h.url], [profileEntry(other, null, deleted)]))[0]!.results[0]!.ok, true)
  // Started again, past the knock key's count it used before.
  const again = await put(other, await body(2, deleted + 1), h.url, deleted + 1)
  const empty = await listed(h.url, asStudent)
  assert.ok(typeof empty !== 'string' && empty.rows.length === 0, 'a delete drops every knock')
  assert.equal(await leave(h.url, await knock(K1, h.url, again)), 'ok', 'dropped, not closed')
  assert.equal(await leave(h.url, await knock(K2, h.url, again)), 'closed', 'removed before the delete')
  await put(other, await body(2, Date.now()), h.url)
  const kept = await listed(h.url, asStudent)
  assert.ok(typeof kept !== 'string')
  assert.deepEqual(kept.rows.map(idOf), [await knockIdOf(K1, OTHER_FOLDER)], 'a later start drops no knock')
})

test('a knock comes whole once; after a flag, as its id and flag time only; from the start, whole once with its latest flag', async (t) => {
  const h = await host(t)
  const K = newKey()
  const sp = await put(other, { hosts: [h.url], knock: (await listKnock(other.secret, 1)) as Body, keys: keys([student, STUDENT, ALL]) }, h.url)
  const k = await knock(K, h.url, sp)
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
  const k1 = await knock(K1, h.url, tp1)
  assert.equal(await leave(h.url, k1), 'ok')
  // The phone ends, which moves the folder to knock key 2; the laptop is listed, with every right.
  const end = Date.now()
  const moved = await endKey(main.secret, tp1.fields.body!, PHONE, end)
  const tp2 = await put(main, { ...moved, keys: [...(moved.keys as Body[]), ...keys([laptop, LAPTOP, ALL])] }, h.url, end + 1)
  assert.equal((tp2.fields.body!.knock as { count: number }).count, 2)
  const k2 = await knock(K2, h.url, tp2)
  assert.equal(await leave(h.url, k2), 'ok')
  const page = await listed(h.url, asLaptop)
  assert.ok(typeof page !== 'string' && page.rows.length === 2)
  const laptopSecrets = await noteOf(tp2, LAPTOP, laptop)
  assert.deepEqual([...laptopSecrets.keys()], [1, 2])
  const addresses = await Promise.all([K1, K2].map((K) => addressOf(K)))
  for (const row of page.rows) assert.ok(row.kind === 'knock' && addresses.includes((await unlockKnock(row.knock, laptopSecrets)).address))
  assert.equal((await unlockKnock(k1, phoneSecrets)).address.length > 0, true, 'the phone keeps what it could open')
  await assert.rejects(unlockKnock(k2, phoneSecrets), (err: HostError) => err.code === 'locked', 'and opens nothing new')
  assert.equal(await listed(h.url, asPhone), 'unlisted', 'nor lists the knocks')
})

test('a knock counts when the start it leads to counts, names the host the knock names, and lists the folder it is for, whoever locked it', async (t) => {
  const [h, copy] = [await host(t), await host(t)]
  const DESK = '9'.repeat(32)
  const desk = await accessKey(main.secret, DESK)
  await put(main, { hosts: [h.url], knock: (await listKnock(main.secret, 1)) as Body, keys: keys([phone, PHONE, ALL], [desk, DESK, ['write']]) }, h.url)
  const sp = await put(other, { hosts: [h.url], knock: (await listKnock(other.secret, 1)) as Body, keys: keys([student, STUDENT, ALL]) }, h.url)
  const studentSecrets = await noteOf(sp, STUDENT, student)
  /** A conversation `writer` starts at the host, with these members: its key. */
  const conversation = async (members: string[], writer: Writer = asPhone) => {
    const K = newKey()
    assert.equal((await addItems(h.url, [await startItem(writer, K, h.url, members, Date.now())])).results[0]!.ok, true)
    return K
  }
  /** A knock left at the student's host, listed, and opened: the folder that started the conversation it leads to, or the code it fails with. */
  const opened = async (k: Knock) => {
    assert.equal(await leave(h.url, k), 'ok')
    const page = await listed(h.url, asStudent)
    assert.ok(typeof page !== 'string')
    const row = page.rows.find((r) => r.kind === 'knock' && r.knock.fields.knock === k.fields.knock)
    assert.ok(row?.kind === 'knock')
    return openKnock(row, studentSecrets, { profileOf: profileAt([h.url], Date.now()) }).then(
      (o) => o.view.start!.opened.fields.folder,
      (err: HostError) => err.code,
    )
  }
  const both = [FOLDER, OTHER_FOLDER]
  assert.equal(await opened(await knock(await conversation(both), h.url, sp)), FOLDER, 'who started it is the start’s word')
  // Locked by hand from the profile entry's public knock key and the conversation's key alone: no member, no signature.
  const K = await conversation(both)
  const inside = canonical({ v: 1, host: h.url, conversationKey: b64u.encode(K) })
  const outside = canonical({ v: 1, to: OTHER_FOLDER, knock: await knockIdOf(K, OTHER_FOLDER), count: 1 })
  const publicKey = b64u.decode((sp.fields.body!.knock as { key: string }).key)
  assert.equal(await opened(readKnock(blocks(utf8(outside), await lock([publicKey], utf8(inside))))), FOLDER, 'anyone may knock a member')
  assert.equal(await opened(await knock(await conversation([FOLDER]), h.url, sp)), 'locked', 'for a folder that is no member')
  assert.equal(await opened(await knock(await conversation(both, { folder: FOLDER, id: DESK, key: desk }), h.url, sp)), 'locked', 'a start that does not count: its key has no write-conversations')
  assert.equal(await opened(await knock(newKey(), h.url, sp)), 'locked', 'no conversation at all')
  // The conversation's items, copied to another host, and a knock naming that host: its start names the first.
  const real = await conversation(both)
  const items = (await readItems(h.url, await addressOf(real))).rows.map((r) => r.item)
  assert.equal((await addItems(copy.url, items)).results[0]!.ok, true)
  assert.equal(await opened(await knock(real, copy.url, sp)), 'locked', 'a copy at a host the start does not name')
})
