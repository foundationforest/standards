// The host check: a test any host runs against its own origin, to show it answers hosts' five
// requests (README.md, Hosts). It writes from two folders of one seed, under the labels in
// CHECK_LABELS, with access keys it makes, sends each request, and checks every answer and every
// refusal code: entries and their reads, files, and a folder leaving. A package built on hosts
// (hosts/conversations/) runs these checks (checker, hostChecks), then its own, with the same folders.
//
// A refusal the host API lets a host make by its own choice is no failure: a profile entry that
// would make it hold a folder (joining), an entry, a file or a package's own unit it does not take, a
// size or a number it does not take, or a request it is busy for (503), which the check does not
// wait on.
// What such a refusal stops is reported unchecked, with why. To check it all on a host that charges,
// to join or to write, give its payment.
//
// A folder of the seed the host has a profile entry for is first deleted and started again, with new
// keys and its knock key's count past the one it used: a key once listed stays listed, ended, for
// good, so without that each run would leave every key it made in the profile entry. After the
// delete the host does not hold the folder, so starting it again is joining, every run.

import { type AccessKey, type MainKey, accessKey, accessKeyFrom, mainKey, newAccessKeyId } from '@foundationforest/keys'
import { hex, utf8 } from './bytes.ts'
import { type Json, canonical } from './canonical.ts'
import { ENTRIES_TYPE, type Payment, READ_TIMEOUT_MS, type Reach, type Result, getFile, readAll, readPage } from './client.ts'
import { type Body, type Entry, MAX_FUTURE_MS, type Writer, entry, folderIdOf, isDelete, profileEntry } from './entry.ts'
import { type FileName, fileOf } from './files.ts'
import { endKey, giveNotes, listKey, listKnock } from './notes.ts'
import { type Right, knockOf, normalizeOrigin } from './profile.ts'
import { blocks } from './signed.ts'

/** The labels of the check's two folders: a seed's folders under them are what it writes to. */
export const CHECK_LABELS = ['check/a', 'check/b'] as const

export type HostCheck = { name: string; status: 'ok' | 'failed' | 'unchecked'; why?: string }
export type CheckOptions = {
  /** A seed whose folders under CHECK_LABELS each run uses again, so a host does not pile up check folders; a new one each run when omitted. */
  seed?: Uint8Array
  /** The media type of the file the check uploads, and of the locked file it sends: `image/png` when omitted. */
  type?: string
  /** The payment each write carries, for a host that charges (client.ts's Payment): none when omitted. */
  payment?: Payment
}

/** What the host refused by its own choice, as the host API lets it: the check stops there, unchecked. */
export class Unchecked extends Error {}
/** The codes a host may answer by its own choice. */
export const OWN_CHOICE = ['refused', 'size', 'batch', 'stopped']
export const MINUTE = 60_000
/** Every right but read: the check's keys write entries, read and write conversations. */
const ALL: Right[] = ['write', 'read-conversations', 'write-conversations']

/** A check's requirement: an Error with why, where it fails. */
export function expect(ok: boolean, why: string): asserts ok {
  if (!ok) throw new Error(why)
}

/** One of the check's folders: its main key, its folder id, its current profile entry and body, and the access key it writes with, new each time it starts. */
export type Folder = { label: string; main: MainKey; id: string; body: Body; writer: Writer; profile?: Entry }
/** A body of one or more units the host is sent (entries, or a package's own), the code it should refuse it with, and what it is. */
export type Case = [body: Uint8Array, code: string, what: string]

/** Each check, run against the host at `url`, in order: hosts' own (hostChecks). */
export async function checkHost(url: string, options: CheckOptions = {}): Promise<HostCheck[]> {
  const c = await checker(url, options)
  if (!('run' in c)) return c
  await hostChecks(c)
  return c.results
}

/** What the checks share: the host, its folders, and the requests they send. */
export type Checker = Awaited<ReturnType<typeof makeChecker>>

/** The checker for the host at `url`; or, where `url` is no origin, the one failed check that says so. */
export async function checker(url: string, options: CheckOptions = {}): Promise<Checker | HostCheck[]> {
  const host = normalizeOrigin(url)
  if (!host) return [{ name: 'the host is an origin', status: 'failed', why: `${url} is no origin, https (http only on loopback)` }]
  return makeChecker(host, options)
}

async function makeChecker(host: string, options: CheckOptions) {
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
  const stranger: AccessKey = await accessKeyFrom(crypto.getRandomValues(new Uint8Array(32)))
  /** Times that only go forward, and past anything the host holds for these folders. */
  let last = 0
  const time = () => (last = Math.max(Date.now(), last + 1))
  /** Why the host does not hold both folders, while it does not: the checks that need them stop there, unchecked. */
  let away: string | undefined = 'the host did not take the check’s folders: the first check says why'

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
  const reach: Reach = { fetch: hostFetch }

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
    if (away) throw new Unchecked(away)
  }

  // ------------------------------------------------------------------------------------------
  // Requests, one thing each.

  /** A write's headers: its content type, and the payment, if any, unless told not to pay. */
  const headers = async (type: string, body: Uint8Array, pay = true): Promise<Record<string, string>> => {
    const payment = pay ? await options.payment?.(host, body) : undefined
    return { 'content-type': type, ...(payment !== undefined && { 'forest-payment': payment }) }
  }
  /** One unit (an entry, or a package's own), alone in a request: the host's one result for it. A 413 is a size the host does not take. */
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
  const refuses = async (path: string, cases: Case[], options: { type?: string } = {}) => {
    for (const [body, code, what] of cases) {
      const r = await send(path, body, options)
      if (!r.ok && OWN_CHOICE.includes(r.error ?? '') && !OWN_CHOICE.includes(code)) throw new Unchecked(`the host refused ${what} by its own choice, ${r.error}, before the check it is for`)
      expect(!r.ok && r.error === code, `${what}: answered ${r.ok ? 'ok' : r.error}, not ${code}`)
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

  /** Write a folder's profile entry with this body, its notes given again, naming these files, if any, and keep it as the folder's. */
  const profile = async (f: Folder, body: Body, what: string, pay = true, files?: FileName[]) => {
    const e = profileEntry(f.main, await giveNotes(f.main.secret, body), time(), files)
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
  /**
   * A folder started: a delete first, if the host has a profile entry for it, then a profile entry
   * with a new key, starting now, its knock key past any it used. That is joining: after a delete,
   * the host does not hold the folder.
   */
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
  return {
    host, type, a, b, nobody, stranger, reach, hostFetch, results, run, needsFolders, time,
    setAway: (why: string | undefined) => void (away = why),
    headers, send, take, refuses, put, fetched, takeEntry, ids, reframe, profile, newKeyFor, start,
  }
}

/** Hosts' own checks, in order: entries, their reads, files, and a folder leaving. */
export async function hostChecks(c: Checker): Promise<void> {
  const { host, type, a, b, nobody, stranger, reach, run, needsFolders, time, send, refuses, put, fetched, takeEntry, ids, reframe, profile, newKeyFor, start } = c

  await run('takes a folder’s profile entry and entries, and serves them, one folder’s and everyone’s, in the order taken', async () => {
    await start(a)
    await start(b)
    c.setAway(undefined)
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

  await run('keeps only the profile entry of a folder that left, taking and serving no other entry and no file, and takes it back as joining', async () => {
    needsFolders()
    const bytes = crypto.getRandomValues(new Uint8Array(64))
    const name = fileOf(bytes, type)
    await takeEntry(entry(b.writer, 'check/leave', { check: 'leave' }, time(), [name]), 'an entry naming a file')
    const answer = await put(name.sha256, type, bytes)
    expect(answer === 'ok', `the bytes a current entry names: answered ${answer}, not ok`)
    const named = b.profile!
    // The profile entry that leaves names a file of its own, which the host does not take either.
    const own = crypto.getRandomValues(new Uint8Array(64))
    const ownName = fileOf(own, type)
    const left = await profile(b, { ...b.body, hosts: ['https://elsewhere.example'] }, 'a profile entry that no longer names the host', true, [ownName])
    /** Back on the host, so the checks after this one find the folder: joining, the host's own choice. Where it refuses, they stop, unchecked, with why. */
    const back = () =>
      profile(b, { ...b.body, hosts: [host] }, 'a profile entry that names the host again, joining it').catch((err: Error) => {
        c.setAway(`the folder check/b did not come back: ${err.message}`)
        throw err
      })
    try {
      const held = await ids(b.id)
      expect(held.length === 1 && held[0] === left.id, `the folder’s read served ${held.length} entries after it left, not its profile entry alone`)
      expect((await fetched(name.sha256)).status === 404, 'a file only the folder named was still served after it left')
      const ownAnswer = await put(ownName.sha256, type, own)
      expect(ownAnswer === '400 unnamed', `bytes only the profile entry of a folder that left names: answered ${ownAnswer}, not 400 unnamed`)
      await refuses('/v1/entries', [
        [entry(b.writer, 'check/leave', { check: 'after' }, time()).bytes, 'elsewhere', 'an entry for a folder that left'],
        [named.bytes, 'older', 'the profile entry that named the host, again'],
      ])
    } catch (err) {
      await back().catch(() => {})
      throw err
    }
    await back()
    await takeEntry(entry(b.writer, 'check/leave', { check: 'back' }, time()), 'an entry once the folder is back')
  })
}
