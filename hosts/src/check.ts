// The host check: a test any host runs against its own origin, to show it answers the host API's
// eleven requests (README.md, Hosts). It writes from two folders of one seed, under the labels in
// CHECK_LABELS, with access keys it makes, sends each request, and checks every answer and every
// refusal code: entries and their reads, files, items and the conversation's read, knocks, flags,
// and the list and remove requests.
//
// A refusal the host API lets a host make by its own choice is no failure: the first profile entry
// of a folder it does not hold yet, an entry, a file, an item or a knock it does not take, a size or
// a number it does not take, or a request it is busy for (503), which the check does not wait on.
// What such a refusal stops is reported unchecked, with why. To check it all on a host that charges
// to join, give a seed whose folders under CHECK_LABELS the host holds already, and on a host that
// charges for writes, its payment.
//
// A folder of the seed the host holds already is first deleted and started again, with new keys and
// its knock key's count past the one it used: a key once listed stays listed, ended, for good, so
// without that each run would leave every key it made in the profile entry.

import { type MainKey, accessKey, accessKeyFrom, mainKey, newAccessKeyId, newKey, sign } from '@foundationforest/keys'
import { base58, hex, utf8 } from './bytes.ts'
import { type Json, canonical } from './canonical.ts'
import { ENTRIES_TYPE, type Payment, READ_TIMEOUT_MS, type Result, fetchFile, getFile, listKnocks, openKnock, profileAt, readAll, readItems, readPage } from './client.ts'
import { addressOf, messageItem, openItem, startItem, viewConversation } from './conversations.ts'
import { type Body, type Entry, MAX_FUTURE_MS, type Writer, entry, folderIdOf, isDelete, profileEntry } from './entry.ts'
import { LOCKED_FILE_TYPE, fileOf } from './files.ts'
import { type Knock, REQUEST_WINDOW_MS, knock, listRequest, removeRequest } from './knocks.ts'
import { lockFile, openFile } from './locked.ts'
import { endKey, giveNotes, listKey, listKnock, openNote } from './notes.ts'
import { type Right, knockOf, normalizeOrigin } from './profile.ts'
import { blocks, signText } from './signed.ts'

/** The labels of the check's two folders: a seed's folders under them are what it writes to. */
export const CHECK_LABELS = ['check/a', 'check/b'] as const

export type HostCheck = { name: string; status: 'ok' | 'failed' | 'unchecked'; why?: string }
export type CheckOptions = {
  /** A seed whose folders under CHECK_LABELS the host holds already; a new one each run when omitted. */
  seed?: Uint8Array
  /** The media type of the file the check uploads, and of the locked file it sends: `image/png` when omitted. */
  type?: string
  /** The payment each write carries, for a host that charges (client.ts's Payment): none when omitted. */
  payment?: Payment
}

/** What the host refused by its own choice, as the host API lets it: the check stops there, unchecked. */
class Unchecked extends Error {}
/** The codes a host may answer by its own choice. */
const OWN_CHOICE = ['refused', 'size', 'batch']
const MINUTE = 60_000
/** Every right: the check's keys write entries, read and write conversations. */
const ALL: Right[] = ['write', 'read-conversations', 'write-conversations']

function expect(ok: boolean, why: string): asserts ok {
  if (!ok) throw new Error(why)
}

/** One of the check's folders: its main key, its folder id, its current profile entry and body, and the access key it writes with, new each time it starts. */
type Folder = { label: string; main: MainKey; id: string; body: Body; writer: Writer; profile?: Entry }

/** Each check, run against the host at `url`, in order. */
export async function checkHost(url: string, options: CheckOptions = {}): Promise<HostCheck[]> {
  const host = normalizeOrigin(url)
  if (!host) return [{ name: 'the host is an origin', status: 'failed', why: `${url} is no origin, https (http only on loopback)` }]
  const seed = options.seed ?? crypto.getRandomValues(new Uint8Array(32))
  const type = options.type ?? 'image/png'
  const folders = await Promise.all(
    CHECK_LABELS.map(async (label): Promise<Folder> => {
      const main = await mainKey(seed, label)
      const id = folderIdOf(main.publicKey)
      const key = newAccessKeyId()
      return { label, main, id, body: {}, writer: { folder: id, id: key, key: await accessKey(main.secret, key) } }
    }),
  )
  const [a, b] = folders as [Folder, Folder]
  /** A folder of no seed the check holds: no host holds it. */
  const nobody = await mainKey(crypto.getRandomValues(new Uint8Array(32)), 'check/nobody')
  const stranger = await accessKeyFrom(crypto.getRandomValues(new Uint8Array(32)))
  /** Times that only go forward, and past anything the host holds for these folders. */
  let last = 0
  const time = () => (last = Math.max(Date.now(), last + 1))
  /** Whether the host holds both folders. */
  let holds = false

  /** Why the check under way stopped, once the host answered it 503: set by hostFetch. */
  let busy: string | undefined
  /**
   * The fetch of every request the check sends, its reads through the client included: a 503 is
   * the host's own choice, busy, and stops the check it is in, unchecked, with no wait. A read that
   * skips a host that fails (readFolder, fetchFile) hides that stop, so `run` reads `busy` too.
   */
  const hostFetch: typeof fetch = async (input, init) => {
    const res = await fetch(input, init)
    if (res.status !== 503) return res
    await res.body?.cancel()
    busy = 'the host answered 503, busy, by its own choice'
    throw new Unchecked(busy)
  }
  const reach = { fetch: hostFetch }

  const results: HostCheck[] = []
  const run = async (name: string, check: () => Promise<void>) => {
    busy = undefined
    try {
      await check()
      results.push({ name, status: 'ok' })
    } catch (err) {
      results.push({ name, status: err instanceof Unchecked || busy ? 'unchecked' : 'failed', why: busy ?? (err as Error).message })
    }
  }
  const needsFolders = () => {
    if (!holds) throw new Unchecked('the host holds no folder of this seed: give the check a seed whose folders it holds')
  }

  // ------------------------------------------------------------------------------------------
  // Requests, one thing each.

  /** A write's headers: its content type, and the payment, if any, unless told not to pay. */
  const headers = async (type: string, body: Uint8Array, pay = true): Promise<Record<string, string>> => {
    const payment = pay ? await options.payment?.(host, body) : undefined
    return { 'content-type': type, ...(payment !== undefined && { 'forest-payment': payment }) }
  }
  /** One entry, item, knock or flag, alone in a request: the host's one result for it. A 413 is a size the host does not take. */
  const send = async (path: string, body: Uint8Array, options: { type?: string; pay?: boolean } = {}): Promise<Result> => {
    const res = await hostFetch(`${host}${path}`, { method: 'POST', headers: await headers(options.type ?? ENTRIES_TYPE, body, options.pay ?? true), body: new Uint8Array(body) })
    if (res.status === 413) {
      await res.body?.cancel()
      return { i: 0, ok: false, error: 'size' }
    }
    expect(res.status === 200, `POST ${path} answered ${res.status}`)
    const answers = (await res.text()).split('\n').filter((l) => l).map((l) => JSON.parse(l) as Result)
    expect(answers.length === 1 && answers[0]!.i === 0, `POST ${path} gave ${answers.length} results for one`)
    return answers[0]!
  }
  /** One the host takes, or refuses by its own choice, which stops the check unchecked. */
  const take = async (path: string, body: Uint8Array, what: string, options: { type?: string; pay?: boolean } = {}) => {
    const r = await send(path, body, options)
    if (r.ok) return r
    if (OWN_CHOICE.includes(r.error ?? '')) throw new Unchecked(`the host refused ${what} by its own choice: ${r.error}${r.message ? `, ${r.message}` : ''}`)
    throw new Error(`the host refused ${what}: ${r.error}${r.message ? `, ${r.message}` : ''}`)
  }
  /** Ones the host refuses, each with its code, in the host API's order. One it refuses by its own choice stops the check, unchecked. */
  const refuses = async (path: string, cases: Array<[body: Uint8Array, code: string, what: string]>, options: { type?: string } = {}) => {
    for (const [body, code, what] of cases) {
      const r = await send(path, body, options)
      if (!r.ok && OWN_CHOICE.includes(r.error ?? '') && !OWN_CHOICE.includes(code)) throw new Unchecked(`the host refused ${what} by its own choice, ${r.error}, before the check it is for`)
      expect(!r.ok && r.error === code, `${what}: answered ${r.ok ? 'ok' : r.error}, not ${code}`)
    }
  }
  /** Signed requests to list or remove knocks the host refuses, each answered 400 with its code. */
  const refusesRequests = async (path: string, cases: Array<[body: Uint8Array, code: string, what: string]>) => {
    for (const [body, code, what] of cases) {
      const res = await hostFetch(`${host}${path}`, { method: 'POST', headers: { 'content-type': ENTRIES_TYPE }, body: new Uint8Array(body) })
      const answer = (await res.json().catch(() => ({}))) as { ok?: boolean; error?: string }
      expect(res.status === 400 && answer.ok === false && answer.error === code, `${what}: answered ${res.status} ${answer.error ?? ''}, not 400 ${code}`)
    }
  }
  /** Bytes put to the host as a file, by their hash: `ok`, the host's message, or its status and error. A refusal by its own choice stops the check, unchecked. */
  const put = async (sha256: string, type: string, body: Uint8Array) => {
    const res = await hostFetch(`${host}/v1/files/${sha256}`, { method: 'PUT', headers: await headers(type, body), body: new Uint8Array(body) })
    if (res.status === 413) throw new Unchecked('the host refused a file for its size, by its own choice')
    const answer = (await res.json().catch(() => ({}))) as { ok?: boolean; error?: string; message?: string }
    if (!answer.ok && OWN_CHOICE.includes(answer.error ?? '')) throw new Unchecked(`the host refused a file by its own choice: ${answer.error}`)
    return answer.ok ? (answer.message ?? 'ok') : `${res.status} ${answer.error}`
  }
  /** A file read as a reader reads it (getFile): a redirect to the bytes is an answer, as long as fetchFile could follow it. */
  const fetched = async (sha256: string) => {
    const res = await getFile(`${host}/v1/files/${sha256}`, { signal: AbortSignal.timeout(READ_TIMEOUT_MS), ...reach })
    return { status: res.status, type: res.headers.get('content-type'), bytes: new Uint8Array(await res.arrayBuffer()) }
  }
  const takeEntry = (e: Entry, what: string, pay = true) => take('/v1/entries', e.bytes, what, { pay })
  const ids = async (folder: string) => (await readAll(host, { folder, ...reach })).entries.map((e) => e.id)
  /** An entry's text changed, or replaced by `text`, its locked bytes and signature kept: what a host refuses by its fields, before the signature. */
  const reframe = (e: Entry, change: { [key: string]: Json } | string) =>
    blocks(utf8(typeof change === 'string' ? change : canonical({ ...(e.fields as unknown as { [key: string]: Json }), ...change })), e.locked, e.signature)

  // ------------------------------------------------------------------------------------------
  // The check's folders: each profile entry signed by the main key, its notes given again.

  /** Write a folder's profile entry with this body, its notes given again, and keep it as the folder's. */
  const profile = async (f: Folder, body: Body, what: string, pay = true) => {
    const e = profileEntry(f.main, await giveNotes(f.main.secret, body), time())
    await takeEntry(e, what, pay)
    f.body = e.fields.body!
    f.profile = e
    return e
  }
  /** A new access key for a folder, with these rights, listed in a body. */
  const newKeyFor = async (f: Folder, rights: Right[]) => {
    const id = newAccessKeyId()
    const key = await accessKey(f.main.secret, id)
    return { writer: { folder: f.id, id, key } as Writer, listed: listKey(key, id, rights) as unknown as Json }
  }
  /** A folder started: a delete first, if the host holds the folder already, then a profile entry with a new key, starting now, its knock key past any it used. */
  const start = async (f: Folder) => {
    const held = (await readAll(host, { folder: f.id, ...reach })).entries
    for (const e of held) last = Math.max(last, e.fields.time)
    const was = held.find((e) => e.fields.path === 'profile')
    if (was) await takeEntry(profileEntry(f.main, null, time()), 'a delete at a folder’s profile')
    const count = (was && !isDelete(was) ? (knockOf(was.fields.body)?.count ?? 0) : 0) + 1
    const { writer, listed } = await newKeyFor(f, ALL)
    f.writer = writer
    const at = time()
    await profile(f, { hosts: [host], label: f.label, start: at, knock: (await listKnock(f.main.secret, count)) as unknown as Json, keys: [listed] }, 'a folder’s profile entry')
  }
  /** The knock secrets a folder's writer holds, from its note. */
  const knockKeys = async (f: Folder) => {
    const note = (f.body.keys as Array<{ id: string; note?: string }>).find((k) => k.id === f.writer.id)?.note
    expect(note !== undefined, 'the key with read-conversations has no note')
    return (await openNote(f.writer.key as { private: { encryption: Uint8Array } }, note)).knockKeys
  }
  const knockCount = (f: Folder) => knockOf(f.body)!.count
  const leave = (k: Knock, what: string) => take('/v1/knocks', k.bytes, what)
  const flag = (to: string, id: string) => send('/v1/flags', utf8(JSON.stringify([{ to, knock: id }])), { type: 'application/json', pay: false })

  // The conversation the checks share: a starts it, with b; both are members.
  const conversation = newKey()
  let started = false
  const startConversation = async () => {
    if (started) return
    await take('/v1/items', (await startItem(a.writer, conversation, host, [a.id, b.id], time())).bytes, 'a conversation’s start')
    started = true
  }

  await run('takes a folder’s profile entry and entries, and serves them, one folder’s and everyone’s, in the order taken', async () => {
    await start(a)
    await start(b)
    holds = true
    const written = entry(a.writer, 'check/one', { check: 'one' }, time())
    await takeEntry(written, 'an entry')
    const one = await readAll(host, { folder: a.id, ...reach })
    expect(one.refused.length === 0, `the folder’s read served ${one.refused.length} entries that do not check`)
    expect(one.entries.every((e) => e.fields.folder === a.id), 'one folder’s read served another’s entries')
    expect(JSON.stringify(one.entries.slice(-2).map((e) => e.id)) === JSON.stringify([a.profile!.id, written.id]), 'the folder’s read did not serve the entries last taken, in the order taken')
    let after = one.cursor - 1
    for (let pages = 0; ; pages++) {
      // Everyone's after a cursor: the last entry taken is there, on some page.
      const page = await readPage(host, { after: Math.max(after, 0), ...reach })
      if (page.entries.some((e) => e.id === written.id)) break
      expect(page.entries.length + page.refused.length > 0 && pages < 100, 'everyone’s entries did not include the last one taken')
      after = page.cursor
    }
  })

  await run('refuses an entry that does not check, each with its code', async () => {
    needsFolders()
    const good = entry(a.writer, 'check/two', { check: 'two' }, time())
    const own = a.profile!
    const nobodyWriter = { folder: folderIdOf(nobody.publicKey), id: newAccessKeyId(), key: stranger }
    await refuses('/v1/entries', [
      [reframe(good, good.text.replace('{', '{ ')), 'canonical', 'an entry that is not canonical text'],
      [reframe(good, { more: 1 }), 'shape', 'an entry with a field the standard does not name'],
      [reframe(good, { v: 2 }), 'version', 'an entry of v 2'],
      [reframe(good, { path: 'Check/two' }), 'path', 'an entry at a path with a capital'],
      [reframe(good, { time: -1 }), 'time', 'an entry dated before 1970'],
      [reframe(good, { key: 'x' }), 'key', 'an entry whose key is no access key’s id'],
      [reframe(good, { body: 'text' }), 'body', 'an entry whose body is text'],
      [reframe(own, { body: { ...own.fields.body!, hosts: [] } }), 'profile', 'a profile entry naming no host'],
      [reframe(good, { files: [{ sha256: 'x', type, size: 1 }] }), 'files', 'an entry naming a file by no hash'],
      [reframe(own, { key: a.writer.id }), 'unlisted', 'a profile entry an access key signed'],
      [reframe(good, { body: { check: 'forged' } }), 'signature', 'an entry changed after it was signed'],
      [entry(a.writer, 'check/two', { check: 'two' }, Date.now() + MAX_FUTURE_MS + MINUTE).bytes, 'future', 'an entry dated eleven minutes ahead'],
      [entry(nobodyWriter, 'check/two', { check: 'two' }, time()).bytes, 'elsewhere', 'an entry for a folder it does not hold'],
    ])
  })

  await run('keeps the newest at a path: refuses an older version, and takes the same entry again', async () => {
    needsFolders()
    const newer = entry(a.writer, 'check/three', { check: 'newer' }, time())
    await takeEntry(newer, 'an entry')
    await refuses('/v1/entries', [[entry(a.writer, 'check/three', { check: 'older' }, newer.fields.time - 1).bytes, 'older', 'an older version at a path']])
    const again = await send('/v1/entries', newer.bytes)
    expect(again.ok, `the same entry again: answered ${again.error}`)
  })

  await run('takes a newer profile entry for a folder it holds, unpaid, so a person can always update, and refuses one that goes backward', async () => {
    needsFolders()
    await profile(b, { ...b.body, hosts: [host, 'https://elsewhere.example'] }, 'a profile entry')
    // Unpaid, and no larger than the one it holds: a host charges for no such profile entry.
    const smaller = profileEntry(b.main, await giveNotes(b.main.secret, { ...b.body, hosts: [host] }), time())
    const r = await send('/v1/entries', smaller.bytes, { pay: false })
    expect(r.ok, `a newer profile entry for a folder it holds, no larger, unpaid: answered ${r.error}`)
    b.body = smaller.fields.body!
    b.profile = smaller
    await refuses('/v1/entries', [[profileEntry(b.main, { ...b.body, keys: [] }, time()).bytes, 'backward', 'a profile entry that no longer lists a key']])
  })

  await run('takes an entry by an access key the profile entry lists with write, refuses one it does not, and once the key has ended, keeps what it wrote and takes nothing more it signs', async () => {
    needsFolders()
    const ending = await newKeyFor(a, ['write'])
    const reading = await newKeyFor(a, ['read-conversations'])
    await profile(a, { ...a.body, keys: [...(a.body.keys as Json[]), ending.listed, reading.listed] }, 'a profile entry listing two more keys')
    const byKey = entry(ending.writer, 'check/key', { check: 'by the key that ends' }, time())
    await takeEntry(byKey, 'an entry by a listed access key')
    await refuses('/v1/entries', [
      [entry({ folder: a.id, id: newAccessKeyId(), key: stranger }, 'check/key', { check: 'unlisted' }, time()).bytes, 'unlisted', 'an entry by a key the profile entry does not list'],
      [entry(reading.writer, 'check/key', { check: 'no write' }, time()).bytes, 'unlisted', 'an entry by a key listed without write'],
    ])
    const end = time()
    const e = profileEntry(a.main, await endKey(a.main.secret, a.body, ending.writer.id, end), end)
    await takeEntry(e, 'a profile entry that ends a key')
    a.body = e.fields.body!
    a.profile = e
    await refuses('/v1/entries', [
      // What it wrote before still counts: another key's older entry at its path is not current.
      [entry(a.writer, 'check/key', { check: 'older' }, byKey.fields.time - 1).bytes, 'older', 'an entry older than one an ended key wrote before it ended'],
      [entry(ending.writer, 'check/ended', { check: 'after the end' }, time()).bytes, 'unlisted', 'an entry by an ended key'],
      [entry(ending.writer, 'check/ended', { check: 'dated before the end' }, byKey.fields.time).bytes, 'unlisted', 'an entry by an ended key, dated before it ended'],
    ])
    expect((await ids(a.id)).includes(byKey.id), 'the folder’s read did not serve what the key wrote before it ended')
  })

  await run('reads after a cursor, one folder’s, and ends with an empty page at the cursor asked with', async () => {
    needsFolders()
    const { cursor } = await readAll(host, { folder: a.id, ...reach })
    const empty = await readPage(host, { folder: a.id, after: cursor, ...reach })
    expect(empty.entries.length === 0 && empty.refused.length === 0, 'a page after the last entry was not empty')
    expect(empty.cursor === cursor, `an empty page gave the cursor ${empty.cursor}, not the one asked with, ${cursor}`)
    const next = entry(a.writer, 'check/four', { check: 'four' }, time())
    await takeEntry(next, 'an entry')
    const since = await readPage(host, { folder: a.id, after: cursor, ...reach })
    expect(JSON.stringify(since.entries.map((e) => e.id)) === JSON.stringify([next.id]), 'the folder’s read after the cursor did not serve the one entry taken since')
  })

  await run('takes a file’s bytes only while a current entry names them, serves them with their type, and refuses bytes that do not match', async () => {
    needsFolders()
    const bytes = crypto.getRandomValues(new Uint8Array(64))
    const name = fileOf(bytes, type)
    const said = (body: Uint8Array, change: { type?: string } = {}) => put(name.sha256, change.type ?? type, body)
    expect((await fetched(name.sha256)).status === 404, 'bytes it does not hold were not 404')
    expect((await said(bytes)) === '400 unnamed', 'bytes no current entry names were not refused 400 unnamed')
    await takeEntry(entry(a.writer, 'check/photo', { check: 'photo' }, time(), [name]), 'an entry naming a file')
    const flipped = Uint8Array.from(bytes, (v, i) => (i === 0 ? v ^ 1 : v))
    for (const [answer, want, what] of [
      [await said(bytes, { type: type === 'image/png' ? 'image/jpeg' : 'image/png' }), '400 shape', 'bytes of another type than the entry names'],
      [await said(bytes.subarray(1)), '400 shape', 'bytes of another size than the entry names'],
      [await said(flipped), '400 hash', 'bytes that do not hash to their name'],
      [await said(bytes), 'ok', 'the bytes a current entry names'],
      [await said(bytes), 'already here', 'the same bytes again'],
    ] as const) expect(answer === want, `${what}: answered ${answer}, not ${want}`)
    const got = await fetched(name.sha256)
    expect(got.status === 200 && got.type === type && hex.encode(got.bytes) === hex.encode(bytes), 'the bytes were not served back, with their type')
  })

  await run('takes items, numbers each conversation’s from 1 in the order taken, takes the same item again, and serves them after a cursor', async () => {
    needsFolders()
    const address = await addressOf(conversation)
    const first = await startItem(a.writer, conversation, host, [a.id, b.id], time())
    const one = await take('/v1/items', first.bytes, 'a conversation’s start')
    started = true
    const reply = await messageItem(b.writer, conversation, { text: 'one' }, time())
    const two = await take('/v1/items', reply.bytes, 'a message')
    expect(one.number === 1 && two.number === 2, `a new conversation’s first two items were numbered ${one.number} and ${two.number}, not 1 and 2`)
    const again = await send('/v1/items', first.bytes)
    expect(again.ok && again.number === 1, `the same item again: answered ${again.ok ? `number ${again.number}` : again.error}, not ok with its number, 1`)
    const all = await readItems(host, address, reach)
    expect(all.refused.length === 0, `the conversation’s read served ${all.refused.length} items that do not check`)
    expect(JSON.stringify(all.rows.map((r) => [r.number, hex.encode(r.item.bytes)])) === JSON.stringify([[1, hex.encode(first.bytes)], [2, hex.encode(reply.bytes)]]), 'the conversation’s read did not serve its items, numbered, in the order taken')
    expect(all.rows.every((r) => Math.abs(r.time - Date.now()) < MAX_FUTURE_MS), 'an item’s time is not when the host took it')
    const since = await readItems(host, address, { after: 1, ...reach })
    expect(since.rows.length === 1 && since.rows[0]!.number === 2 && since.cursor === 2, 'the read after number 1 did not serve item 2 alone')
    const view = await viewConversation(host, all.rows, conversation, profileAt([host], Date.now(), reach))
    expect(view.start !== null && view.items.length === 2, 'the conversation’s items do not count for a reader: its start and its message')
  })

  await run('refuses an item that does not check, each with its code', async () => {
    needsFolders()
    const good = await messageItem(a.writer, conversation, { text: 'two' }, time())
    const text = (change: { [key: string]: Json }) => blocks(utf8(canonical({ ...(good.fields as unknown as { [key: string]: Json }), ...change })), good.locked)
    await refuses('/v1/items', [
      [blocks(utf8(good.text.replace('{', '{ ')), good.locked), 'canonical', 'an item that is not canonical text'],
      [text({ more: 1 }), 'shape', 'an item with a field the standard does not name'],
      [text({ address: 'x' }), 'shape', 'an item at no address'],
      [blocks(utf8(good.text), new Uint8Array()), 'shape', 'an item with no locked bytes'],
      [text({ v: 2 }), 'version', 'an item of v 2'],
      [text({ files: [{ sha256: '0'.repeat(64), type, size: 1 }] }), 'files', 'an item naming a file that is not locked'],
    ])
  })

  await run('takes a locked file an item names, and serves it to a member, who opens it', async () => {
    needsFolders()
    await startConversation()
    const plain = crypto.getRandomValues(new Uint8Array(64))
    const locked = await lockFile(plain, type)
    const item = await messageItem(a.writer, conversation, { text: 'a file' }, time(), { files: [locked.file] })
    const { number } = await take('/v1/items', item.bytes, 'an item naming a locked file')
    const answer = await put(locked.file.sha256, LOCKED_FILE_TYPE, locked.bytes)
    expect(answer === 'ok', `the locked file an item names: answered ${answer}, not ok`)
    // b's app: the item, opened with the conversation's key, then the file from the conversation's host.
    const row = (await readItems(host, await addressOf(conversation), { after: number! - 1, ...reach })).rows[0]
    expect(row !== undefined && row.number === number, 'the conversation’s read did not serve the item')
    const opened = await openItem(row.item, conversation)
    const file = opened.kind === 'message' ? opened.fields.files?.[0] : undefined
    expect(file !== undefined && file.sha256 === locked.file.sha256, 'the item did not carry the locked file')
    const got = await fetchFile([host], file.sha256, reach)
    expect(got !== null && got.type === LOCKED_FILE_TYPE, `the host did not serve the locked file with its hash, as ${LOCKED_FILE_TYPE}`)
    expect(hex.encode(await openFile(file, got.bytes)) === hex.encode(plain) && file.type === type, 'the locked file did not open to the bytes locked, of the type the item gives')
  })

  /** The knock a left at b's folder, for the shared conversation. */
  let left: Knock | undefined

  await run('takes a knock for a folder whose profile entry here names it and lists a knock key, at that count, keeps the first, and refuses each other with its code', async () => {
    needsFolders()
    await startConversation()
    const was = b.profile!
    const count = knockCount(b)
    // Knocks for the profile entry the host holds, then for the same folder with no knock key.
    await profile(b, { ...b.body, knock: { count } }, 'a profile entry with a knock key’s count only')
    await refuses('/v1/knocks', [[(await knock(conversation, host, was)).bytes, 'closed', 'a knock for a folder whose profile entry lists no knock key']])
    await profile(b, { ...b.body, knock: (await listKnock(b.main.secret, count + 1)) as unknown as Json }, 'a profile entry moving to the next knock key')
    const old = await knock(conversation, host, was)
    const good = await knock(conversation, host, b.profile!)
    const text = (change: { [key: string]: Json }) => blocks(utf8(canonical({ ...(good.fields as unknown as { [key: string]: Json }), ...change })), good.locked)
    const unheld = profileEntry(nobody, { hosts: [host], knock: (await listKnock(nobody.secret, 1)) as unknown as Json }, time())
    await refuses('/v1/knocks', [
      [blocks(utf8(good.text.replace('{', '{ ')), good.locked), 'canonical', 'a knock that is not canonical text'],
      [text({ more: 1 }), 'shape', 'a knock with a field the standard does not name'],
      [text({ knock: 'x' }), 'shape', 'a knock with no knock id'],
      [text({ v: 2 }), 'version', 'a knock of v 2'],
      [(await knock(conversation, host, unheld)).bytes, 'elsewhere', 'a knock for a folder it does not hold'],
      [old.bytes, 'count', 'a knock locked to an older knock key'],
    ])
    await leave(good, 'a knock')
    left = good
    const again = await send('/v1/knocks', (await knock(conversation, host, b.profile!)).bytes)
    expect(again.ok, `another knock with the same id: answered ${again.error}, not ok, as already here`)
    const page = await listKnocks(host, listRequest(b.writer, time()), reach)
    const held = page.rows.find((r) => r.kind === 'knock' && r.knock.fields.knock === good.fields.knock)
    expect(held?.kind === 'knock' && hex.encode(held.knock.bytes) === hex.encode(good.bytes), 'the list did not serve the first knock with its id, whole')
    const opened = await openKnock(held, await knockKeys(b), { profileOf: profileAt([host], Date.now(), reach), ...reach })
    expect(hex.encode(opened.conversationKey) === hex.encode(conversation), 'b’s key did not open the knock to a’s conversation')
  })

  await run('lists a folder’s knocks to a key with read-conversations, by a signed request, after a cursor, and refuses each other request with its code', async () => {
    needsFolders()
    if (!left) throw new Unchecked('no knock was left to list: the check that leaves one stopped first')
    const request = listRequest(b.writer, time())
    const all = await listKnocks(host, request, reach)
    expect(all.refused.length === 0, `the list served ${all.refused.length} knocks that do not check, or are another folder’s`)
    expect(all.rows.some((r) => r.kind === 'knock' && r.knock.fields.knock === left!.fields.knock), 'the list did not serve the knock left')
    const empty = await listKnocks(host, request, { after: all.cursor, ...reach })
    expect(empty.rows.length === 0 && empty.cursor === all.cursor, 'a list after the cursor was not empty, at the cursor asked with')
    const signed = (value: { [key: string]: Json }, key = b.writer.key) => signText(value, (bytes) => sign(key, bytes)).bytes
    const fields = { v: 1, folder: b.id, key: b.writer.id, time: time(), request: 'list' }
    const writes = await newKeyFor(b, ['write-conversations'])
    await profile(b, { ...b.body, keys: [...(b.body.keys as Json[]), writes.listed] }, 'a profile entry listing a key without read-conversations')
    await refusesRequests('/v1/knocks/list', [
      [signed({ ...fields, more: 1 }), 'shape', 'a list request with a field the standard does not name'],
      [signed({ ...fields, request: 'remove', knock: left!.fields.knock }), 'shape', 'a remove request sent to list'],
      [signed({ ...fields, v: 2 }), 'version', 'a list request of v 2'],
      [signed({ ...fields, time: Date.now() - REQUEST_WINDOW_MS - MINUTE }), 'time', 'a list request eleven minutes old'],
      [signed({ ...fields, folder: folderIdOf(nobody.publicKey) }), 'elsewhere', 'a list request for a folder it does not hold'],
      [signed({ ...fields, key: newAccessKeyId() }), 'unlisted', 'a list request by a key the profile entry does not list'],
      [listRequest(writes.writer, time()).bytes, 'unlisted', 'a list request by a key listed without read-conversations'],
      [signed(fields, stranger), 'signature', 'a list request another key signed'],
    ])
  })

  await run('raises a flag on a knock it holds, refuses one on no knock, and lists a flagged knock again as its id and flag time', async () => {
    needsFolders()
    if (!left) throw new Unchecked('no knock was left to flag: the check that leaves one stopped first')
    const request = listRequest(b.writer, time())
    const { cursor } = await listKnocks(host, request, reach)
    const raised = await flag(b.id, left.fields.knock)
    expect(raised.ok, `a flag on a knock it holds: answered ${raised.error}`)
    const none = await flag(b.id, base58.encode(crypto.getRandomValues(new Uint8Array(32))))
    expect(!none.ok && none.error === 'unknown', `a flag on no knock it holds: answered ${none.ok ? 'ok' : none.error}, not unknown`)
    const shape = await send('/v1/flags', utf8(JSON.stringify([{ to: 'x', knock: left.fields.knock }])), { type: 'application/json', pay: false })
    expect(!shape.ok && shape.error === 'shape', `a flag for no folder id: answered ${shape.ok ? 'ok' : shape.error}, not shape`)
    const since = await listKnocks(host, request, { after: cursor, ...reach })
    const row = since.rows.find((r) => r.kind === 'flag' && r.id === left!.fields.knock)
    expect(row?.kind === 'flag' && Math.abs(row.flag - Date.now()) < MAX_FUTURE_MS, 'the list after the cursor did not serve the flagged knock as its id and flag time')
    expect(!since.rows.some((r) => r.kind === 'knock' && r.knock.fields.knock === left!.fields.knock), 'the list after the cursor served the flagged knock whole again')
    const whole = (await listKnocks(host, request, reach)).rows.filter((r) => (r.kind === 'knock' ? r.knock.fields.knock : r.id) === left!.fields.knock)
    expect(whole.length === 1 && whole[0]!.kind === 'knock' && whole[0]!.flag === row.flag, 'the list from the start did not serve the knock whole, once, with its latest flag time')
  })

  await run('removes a knock by a signed request, and closes its id: a knock or a flag with it again is refused', async () => {
    needsFolders()
    if (!left) throw new Unchecked('no knock was left to remove: the check that leaves one stopped first')
    const id = left.fields.knock
    await refusesRequests('/v1/knocks/remove', [[listRequest(b.writer, time()).bytes, 'shape', 'a list request sent to remove']])
    const res = await hostFetch(`${host}/v1/knocks/remove`, { method: 'POST', headers: { 'content-type': ENTRIES_TYPE }, body: new Uint8Array(removeRequest(b.writer, id, time()).bytes) })
    const answer = (await res.json().catch(() => ({}))) as { ok?: boolean; error?: string }
    expect(res.status === 200 && answer.ok === true, `a remove request: answered ${res.status} ${answer.error ?? ''}`)
    const listed = await listKnocks(host, listRequest(b.writer, time()), reach)
    expect(!listed.rows.some((r) => (r.kind === 'knock' ? r.knock.fields.knock : r.id) === id), 'the list still served the knock removed')
    await refuses('/v1/knocks', [[(await knock(conversation, host, b.profile!)).bytes, 'closed', 'a knock whose id was removed']])
    const closed = await flag(b.id, id)
    expect(!closed.ok && closed.error === 'closed', `a flag on a removed knock: answered ${closed.ok ? 'ok' : closed.error}, not closed`)
  })

  await run('drops a folder’s knocks on a delete at its profile, and none on a later start', async () => {
    needsFolders()
    // Another conversation: the shared one's knock id is closed at b.
    const other = newKey()
    const before = await knock(other, host, b.profile!)
    await leave(before, 'a knock')
    await start(b)
    const after = await listKnocks(host, listRequest(b.writer, time()), reach)
    expect(!after.rows.some((r) => r.kind === 'knock' && r.knock.fields.knock === before.fields.knock), 'the list served a knock taken before the folder was deleted')
    // Dropped, not closed: the same id is taken again, at the new knock key.
    const again = await knock(other, host, b.profile!)
    await leave(again, 'a knock dropped by a delete, again')
    await profile(b, { ...b.body, start: time() }, 'a profile entry that starts the folder again')
    const kept = await listKnocks(host, listRequest(b.writer, time()), reach)
    expect(kept.rows.some((r) => r.kind === 'knock' && r.knock.fields.knock === again.fields.knock), 'a later start dropped a knock')
  })

  return results
}
