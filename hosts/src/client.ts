// Talking to hosts over HTTP: write entries and read them back; upload and fetch files; add items
// to a conversation and read them back; leave knocks, raise flags, list and remove a folder's
// knocks. Every entry, item and knock read is checked here, and every file's bytes hashed, whatever
// host they came from: a reader trusts no host. A file read follows a host's redirects itself, a few
// at most, each through the caller's fetch (getFile).
//
// How many entries, items, knocks or flags a request or a page holds is each host's choice, and this
// handles any: a request a host finds too big is sent again in halves, and a page is read row by
// row, however long. How large an entry or a file to take is each host's own choice, and each
// reader's: this skips what is larger than it is told to take, MAX_ENTRY_READ and MAX_FILE_READ
// unless told otherwise. A host that answers busy is waited on, a short while at most, and sent the
// same request once more (send).

import { sha256 } from '@noble/hashes/sha2.js'
import { concat, hex, idBytesOf, readU32, utf8 } from './bytes.ts'
import { CODES, type Code } from './codes.ts'
import { type ConversationView, type Item, type ItemRow, type ProfileOf, readItem, viewConversation } from './conversations.ts'
import { type Entry, readEntry } from './entry.ts'
import { HostError, fail } from './fail.ts'
import { fileOf } from './files.ts'
import { type Flag, type Knock, type UnlockedKnock, flagsFor, knock, readKnock, unlockKnock } from './knocks.ts'
import { hostsOf, isHttpsOrLoopback } from './profile.ts'
import { type Signed, parseText, readBlocks } from './signed.ts'
import { type View, viewFolder } from './view.ts'

/**
 * A host's answer to one entry, item, knock or flag of a request: its place in the request, the
 * entry's id or the item's number there, and why not if not taken.
 */
export type Result = { i: number; id?: string; number?: number; ok: boolean; error?: string; message?: string }
/** What to read: after a cursor; one folder's, and only the paths asked under it, if asked. */
export type ReadOptions = { after?: number; folder?: string; paths?: string[] }
export type WriteOutcome = { host: string; status: number; results: Result[]; error?: string }

/** The content type of a request or a page of entries: entries back to back, each three blocks with their lengths. */
export const ENTRIES_TYPE = 'application/octet-stream'
/** A read that has not finished by then is given up. */
export const READ_TIMEOUT_MS = 60_000
/**
 * The largest entry, on the wire, a reader takes unless told otherwise. A profile entry carries the
 * main key's signature, 17,088 bytes, and its access keys, about 3.5 KB each, so this is room for a
 * folder with many keys, and for locked entries with a body of some size.
 */
export const MAX_ENTRY_READ = 1_048_576
/** The largest file a reader takes unless told otherwise: a short video. */
export const MAX_FILE_READ = 50_000_000
/**
 * The most redirects a file read follows: a host may hand it on to where the bytes are, such as a
 * short-lived link into a bucket, and that may hand it on again. Three is room for that, and for a
 * CDN in front, with no loop to follow for long.
 */
export const MAX_FILE_REDIRECTS = 3
const REDIRECT_STATUS = new Set([301, 302, 303, 307, 308])
/**
 * The longest wait for a busy host (503 with Retry-After) that a call takes before sending once more.
 * A host that asks for longer is better left to the app, which can tell the person and try later,
 * than held inside a call.
 */
export const MAX_BUSY_WAIT_MS = 30_000

/** How to reach a host: `fetch` and `redirect` as a read takes them (ReadHow). */
export type Reach = Pick<ReadHow, 'fetch' | 'redirect'>

/**
 * A host's payment: given the host's origin and the bytes one request carries, the value of that
 * request's `forest-payment` header, or none. Called for each request: again for each half of a
 * request sent in halves, but not when a busy host is sent the same request once more, which
 * carries the same header (send). What it holds is the host's own.
 */
export type Payment = (host: string, body: Uint8Array) => string | undefined | Promise<string | undefined>
/** How to write to a host: as Reach, and the payment for each request, when given. */
export type WriteHow = Reach & { payment?: Payment }

/** Write entries to each host: each of the hosts the folder's profile entry names. A host that fails does not stop the others. */
export async function write(hosts: string[], entries: Entry[], how: WriteHow = {}): Promise<WriteOutcome[]> {
  return sendAll(hosts, '/v1/entries', entries.map((e) => e.bytes), joinBytes, how)
}

/** Add items to a conversation at its host (POST /v1/items): anyone may, and a host may charge. Each result taken carries the item's number there. */
export async function addItems(host: string, items: Item[], how: WriteHow = {}): Promise<WriteOutcome> {
  return (await sendAll([host], '/v1/items', items.map((i) => i.bytes), joinBytes, how))[0]!
}

/** Leave knocks at each host (POST /v1/knocks): each of the hosts the folder they are for names. Anyone may, and a host may charge. */
export async function leaveKnocks(hosts: string[], knocks: Knock[], how: WriteHow = {}): Promise<WriteOutcome[]> {
  return sendAll(hosts, '/v1/knocks', knocks.map((k) => k.bytes), joinBytes, how)
}

/** Raise flags at each host (POST /v1/flags): each of the hosts the folders they are for name. Anyone who knows a knock id may; it costs nothing. */
export async function raiseFlags(hosts: string[], flags: Flag[], how: Reach = {}): Promise<WriteOutcome[]> {
  return sendAll(hosts, '/v1/flags', flags, (units) => ({ type: 'application/json', body: utf8(JSON.stringify(units)) }), how)
}

/** What knocking or flagging one member came to: at each host its profile entry names, or why nothing was sent. */
export type MemberOutcome = { folder: string; outcomes: WriteOutcome[]; error?: string }

/**
 * Knock every member, the starter's own folder included: from each member's current profile entry, a
 * knock locked to the knock key it lists, left at every host it names. A folder that takes no knocks
 * gets none (`closed`).
 */
export async function knockMembers(key: Uint8Array, host: string, profiles: Entry[], how: WriteHow = {}): Promise<MemberOutcome[]> {
  return Promise.all(
    profiles.map(async (profile): Promise<MemberOutcome> => {
      const folder = profile.fields.folder
      let k: Knock
      try {
        k = await knock(key, host, profile)
      } catch (err) {
        if (!(err instanceof HostError)) throw err
        return { folder, outcomes: [], error: err.code }
      }
      return { folder, outcomes: await leaveKnocks(hostsOf(profile.fields.body), [k], how) }
    }),
  )
}

/** Raise every member's flag for a conversation, the writer's own included, at every host its current profile entry names. */
export async function flagMembers(key: Uint8Array, profiles: Entry[], how: Reach = {}): Promise<MemberOutcome[]> {
  const flags = await flagsFor(key, profiles.map((p) => p.fields.folder))
  return Promise.all(profiles.map(async (profile, i) => ({ folder: profile.fields.folder, outcomes: await raiseFlags(hostsOf(profile.fields.body), [flags[i]!], how) })))
}

/** One request to each host, the same units to each. A host that fails does not stop the others. */
async function sendAll<T>(hosts: string[], path: string, units: T[], encode: Encode<T>, how: WriteHow): Promise<WriteOutcome[]> {
  return Promise.all(
    hosts.map(async (host): Promise<WriteOutcome> => {
      try {
        return { host, ...(await post(host, path, units, encode, how)) }
      } catch (err) {
        return { host, status: 0, results: [], error: (err as Error).message }
      }
    }),
  )
}

/** How a request carries its units: its content type and its bytes. */
type Encode<T> = (units: T[]) => { type: string; body: Uint8Array }
const joinBytes: Encode<Uint8Array> = (units) => ({ type: ENTRIES_TYPE, body: concat(...units) })

/**
 * One request through `get`. A host that answers busy, 503 with Retry-After in whole seconds, has
 * done nothing with it (README.md, Hosts), so after that wait, when it is MAX_BUSY_WAIT_MS or less,
 * the same request goes once more, its payment header included; the request's signal, if any, ends
 * the wait too. Any other answer, a longer wait, or busy again, is given as it is.
 */
async function send(get: typeof fetch, url: string, init: RequestInit): Promise<Response> {
  const res = await get(url, init)
  const wait = busyWait(res)
  if (wait === undefined) return res
  await res.body?.cancel()
  await sleep(wait, init.signal ?? undefined)
  return get(url, init)
}

/** How long a busy answer asks to wait, in ms: only a 503 with Retry-After in whole seconds, and no more than MAX_BUSY_WAIT_MS. */
function busyWait(res: Response): number | undefined {
  const after = res.headers.get('retry-after')
  if (res.status !== 503 || after === null || !/^[0-9]+$/.test(after)) return undefined
  const ms = Number(after) * 1000
  return ms <= MAX_BUSY_WAIT_MS ? ms : undefined
}

/** A wait of `ms`, which `signal` ends early, with its reason. */
function sleep(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) return reject(signal.reason)
    const stop = () => {
      clearTimeout(timer)
      reject(signal!.reason)
    }
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', stop)
      resolve()
    }, ms)
    signal?.addEventListener('abort', stop, { once: true })
  })
}

/** A write's headers: its content type, and the payment, when the function gives one for this request. */
async function writeHeaders(host: string, type: string, body: Uint8Array, how: WriteHow): Promise<Record<string, string>> {
  const payment = await how.payment?.(host, body)
  return { 'content-type': type, ...(payment !== undefined && { 'forest-payment': payment }) }
}

/**
 * One request; if the host finds it too big (413, whatever its body, or one `batch` refusal), each
 * half again, down to one unit. The status is read first: a body is parsed only from a 200.
 */
async function post<T>(host: string, path: string, units: T[], encode: Encode<T>, how: WriteHow): Promise<{ status: number; results: Result[] }> {
  const { type, body } = encode(units)
  const res = await send(how.fetch ?? fetch, `${host}${path}`, { method: 'POST', headers: await writeHeaders(host, type, body, how), body: new Blob([new Uint8Array(body)]), ...(how.redirect && { redirect: how.redirect }) })
  let results: Result[] = []
  if (res.status === 200) {
    results = (await res.text())
      .split('\n')
      .filter((l) => l)
      .map((l) => JSON.parse(l) as Result)
  } else {
    await res.body?.cancel()
  }
  const tooBig = res.status === 413 || (results.length === 1 && results[0]!.error === 'batch')
  if (!tooBig || units.length < 2) return { status: res.status, results }
  const half = Math.ceil(units.length / 2)
  const first = await post(host, path, units.slice(0, half), encode, how)
  const second = await post(host, path, units.slice(half), encode, how)
  return { status: first.status !== 200 ? first.status : second.status, results: [...first.results, ...second.results.map((r) => ({ ...r, i: r.i + half }))] }
}

export type Page = { entries: Entry[]; cursor: number; refused: Array<{ size: number; reason: string }> }

/**
 * How to read: `maxBytes` is the largest entry taken (MAX_ENTRY_READ when omitted); `timeout` is in
 * ms for the whole read, every page of it (READ_TIMEOUT_MS when omitted). `fetch` is the caller's
 * own (one that refuses private addresses, say), and `redirect` goes to it as fetch takes it:
 * `error` refuses a host that redirects. The global fetch, following redirects, when omitted.
 */
export type ReadHow = { maxBytes?: number; timeout?: number; fetch?: typeof fetch; redirect?: RequestRedirect }

/**
 * One page of what a host holds, after a cursor, in the order it took them, each entry checked: one
 * folder's (POST /v1/folder, the folder id in the body, not the URL), only what counts there now
 * and only the paths asked, when `folder` is given; else every folder's (GET /v1/entries, the
 * feed). A page may be any length; an entry larger than `maxBytes` is skipped unread. It throws on
 * a page not read within `timeout` ms, on one that ends inside a row, and on a cursor that is
 * not a whole number from 0.
 */
export async function readPage(host: string, options: ReadOptions & ReadHow & { signal?: AbortSignal } = {}): Promise<Page> {
  const how = { signal: options.signal ?? AbortSignal.timeout(options.timeout ?? READ_TIMEOUT_MS), ...(options.redirect && { redirect: options.redirect }) }
  const get = options.fetch ?? fetch
  const after = options.after ?? 0
  const res = options.folder !== undefined
    ? await send(get, `${host}/v1/folder`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ folder: options.folder, ...(options.paths && { paths: options.paths }), after }), ...how })
    : await send(get, `${host}/v1/entries?after=${after}`, how)
  if (!res.ok) throw new Error(`${host} answered ${res.status}`)
  const { rows, cursor, refused } = await rowsOf(res, host, options.maxBytes ?? MAX_ENTRY_READ, (bytes) => {
    const e = readEntry(bytes)
    if (options.folder !== undefined && e.fields.folder !== options.folder) throw new HostError('shape', 'not in the folder asked for')
    return e
  })
  return { entries: rows, cursor, refused }
}

/** A page's rows, each read by `read`, with its cursor; a row `read` throws on, or larger than `max`, is refused. */
async function rowsOf<T>(res: Response, host: string, max: number, read: (bytes: Uint8Array) => T | Promise<T>): Promise<{ rows: T[]; cursor: number; refused: Page['refused'] }> {
  const cursor = cursorOf(res, host)
  const rows: T[] = []
  const refused: Page['refused'] = []
  for await (const { bytes, size } of readRows(res, max)) {
    try {
      if (bytes === null) throw new HostError('size', 'larger than this reader takes')
      rows.push(await read(bytes))
    } catch (err) {
      refused.push({ size, reason: err instanceof HostError ? err.code : 'invalid' })
    }
  }
  return { rows, cursor, refused }
}

/**
 * A response's rows, three blocks each (an entry; or the host's text, then an item or a knock), as
 * they arrive, so a page of any length is read without holding more than one row. A row over `max`
 * bytes is not held: it comes out as null, with its size.
 */
async function* readRows(res: Response, max: number): AsyncGenerator<{ bytes: Uint8Array | null; size: number }> {
  if (!res.body) return
  const reader = res.body.getReader()
  let buffer: Uint8Array = new Uint8Array(0)
  let done = false
  // At least `n` bytes in the buffer, or false at the end of the response.
  const fill = async (n: number): Promise<boolean> => {
    while (buffer.length < n && !done) {
      const next = await reader.read()
      if (next.done) done = true
      else buffer = concat(buffer, next.value)
    }
    return buffer.length >= n
  }
  // Pass over `n` bytes without holding them.
  const skip = async (n: number): Promise<void> => {
    while (n > 0) {
      if (!buffer.length && !(await fill(1))) throw new Error('the page ends inside a row')
      const step = Math.min(n, buffer.length)
      buffer = buffer.subarray(step)
      n -= step
    }
  }
  for (;;) {
    if (!(await fill(1))) return
    const parts: Uint8Array[] = []
    let size = 0
    for (let block = 0; block < 3; block++) {
      if (!(await fill(4))) throw new Error('the page ends inside a row')
      const length = readU32(buffer, 0)
      size += 4 + length
      const head = buffer.subarray(0, 4)
      buffer = buffer.subarray(4)
      if (size > max) {
        await skip(length)
        parts.length = 0
        continue
      }
      if (!(await fill(length))) throw new Error('the page ends inside a row')
      parts.push(new Uint8Array(head), buffer.slice(0, length))
      buffer = buffer.subarray(length)
    }
    yield { bytes: size > max ? null : concat(...parts), size }
  }
}

/**
 * A page's `forest-cursor`: a whole number from 0, in its one decimal spelling. Anything else ends
 * the read with an error.
 */
function cursorOf(res: Response, host: string): number {
  const text = res.headers.get('forest-cursor') ?? '0'
  const cursor = Number(text)
  if (!/^(0|[1-9][0-9]*)$/.test(text) || !Number.isSafeInteger(cursor)) throw new Error(`${host} gave a cursor that is not a whole number: ${JSON.stringify(text)}`)
  return cursor
}

/**
 * Everything a host holds (for one folder, if asked), page by page, all within `timeout` ms. A
 * page that holds entries must move the cursor forward, and an empty one ends the read; a host
 * whose cursor stands still or goes back ends it with an error.
 */
export async function readAll(host: string, options: Omit<ReadOptions, 'after'> & ReadHow = {}): Promise<Page> {
  const signal = AbortSignal.timeout(options.timeout ?? READ_TIMEOUT_MS)
  const out: Page = { entries: [], cursor: 0, refused: [] }
  for (;;) {
    const page = await readPage(host, { ...options, after: out.cursor, signal })
    out.entries.push(...page.entries)
    out.refused.push(...page.refused)
    const count = page.entries.length + page.refused.length
    if (!count && page.cursor === out.cursor) return out
    if (page.cursor <= out.cursor) throw new Error(`${host} gave a cursor that does not move forward: ${page.cursor} after ${out.cursor}`)
    out.cursor = page.cursor
  }
}

/**
 * A folder as its hosts show it: the hosts given, then every host its current profile entry names,
 * until no new one turns up; only `paths`, and the profile entry, when asked. A host that fails is
 * skipped, so the others still count, and listed in `failed` with why.
 */
export async function readFolder(hosts: string[], folder: string, now: number, how: ReadHow & { paths?: string[] } = {}): Promise<View & { failed: Array<{ host: string; error: string }> }> {
  const read = new Set<string>()
  const found: Entry[] = []
  const failed: Array<{ host: string; error: string }> = []
  const paths = how.paths && [...new Set(['profile', ...how.paths])]
  for (let next = hosts; next.length; ) {
    for (const host of next) {
      read.add(host)
      try {
        found.push(...(await readAll(host, { ...how, folder, ...(paths && { paths }) })).entries)
      } catch (err) {
        failed.push({ host, error: (err as Error).message })
      }
    }
    next = viewFolder(folder, found, now).hosts.filter((h) => !read.has(h))
  }
  return { ...viewFolder(folder, found, now), failed }
}

/** A ProfileOf that reads a folder's current profile entry at the hosts given, and at every host it names (readFolder). */
export function profileAt(hosts: string[], now: number, how: ReadHow = {}): ProfileOf {
  return async (folder) => (await readFolder(hosts, folder, now, { ...how, paths: [] })).profile
}

/** A conversation's items as its host gives them, after a cursor: each with its number there and the host's time. */
export type ItemPage = { rows: ItemRow[]; cursor: number; refused: Page['refused'] }

/**
 * A conversation's items at its host after a cursor (POST /v1/conversation, the address in the body,
 * not the URL), page by page, all within `timeout` ms. Each row is the host's `{ number, time }`,
 * then the item, checked: one at another address, or whose number is not above the one before, is
 * refused. The cursor is the last number. A host whose cursor stands still or goes back ends the read
 * with an error.
 */
export async function readItems(host: string, address: string, options: { after?: number } & ReadHow = {}): Promise<ItemPage> {
  const signal = AbortSignal.timeout(options.timeout ?? READ_TIMEOUT_MS)
  const out: ItemPage = { rows: [], cursor: options.after ?? 0, refused: [] }
  for (;;) {
    let last = out.cursor
    const res = await send(options.fetch ?? fetch, `${host}/v1/conversation`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ address, after: out.cursor }), signal, ...(options.redirect && { redirect: options.redirect }) })
    if (!res.ok) throw new Error(`${host} answered ${res.status}`)
    const page = await rowsOf(res, host, options.maxBytes ?? MAX_ENTRY_READ, (bytes): ItemRow => {
      const { value, rest } = hostText(bytes)
      if (!isObject(value) || Object.keys(value).length !== 2 || !isWhole(value.number, 1) || !isWhole(value.time, 0)) fail('shape', "an item's row is { number, time }")
      const item = readItem(rest)
      if (item.fields.address !== address) fail('shape', 'not at the address asked for')
      if (value.number <= last) fail('shape', 'its number is not above the one before')
      last = value.number
      return { number: value.number, time: value.time, item }
    })
    if (next(out, page, host)) return out
  }
}

/**
 * A row of a folder's knock list: a knock whole the first time it comes, with when the host took it
 * and its latest flag; after that, each time its flag rises, its knock id and flag time only.
 */
export type KnockRow = { kind: 'knock'; time: number; flag?: number; knock: Knock } | { kind: 'flag'; id: string; flag: number }
export type KnockPage = { rows: KnockRow[]; cursor: number; refused: Page['refused'] }

/**
 * A folder's knocks at a host after a cursor (POST /v1/knocks/list?after=), page by page, with one
 * signed list request (listRequest), which a host takes for ten minutes either side of its time.
 * Each knock is checked, and one for another folder refused. Throws HostError where the host
 * refuses the request.
 */
export async function listKnocks(host: string, request: Signed, options: { after?: number } & ReadHow = {}): Promise<KnockPage> {
  const signal = AbortSignal.timeout(options.timeout ?? READ_TIMEOUT_MS)
  const folder = request.value.folder
  const out: KnockPage = { rows: [], cursor: options.after ?? 0, refused: [] }
  for (;;) {
    const res = await send(options.fetch ?? fetch, `${host}/v1/knocks/list?after=${out.cursor}`, { method: 'POST', headers: { 'content-type': ENTRIES_TYPE }, body: new Blob([new Uint8Array(request.bytes)]), signal, ...(options.redirect && { redirect: options.redirect }) })
    await refusal(res, host)
    const page = await rowsOf(res, host, options.maxBytes ?? MAX_ENTRY_READ, (bytes): KnockRow => {
      const { value, rest, blocks } = hostText(bytes)
      if (isObject(value) && 'knock' in value) {
        if (Object.keys(value).length !== 2 || !idBytesOf(value.knock) || !isWhole(value.flag, 0) || blocks.some((b) => b.length)) fail('shape', "a flag's row is { knock, flag }, then two empty blocks")
        return { kind: 'flag', id: value.knock as string, flag: value.flag }
      }
      if (!isObject(value) || Object.keys(value).some((f) => f !== 'time' && f !== 'flag') || !isWhole(value.time, 0) || ('flag' in value && !isWhole(value.flag, 0))) fail('shape', "a knock's row is { time, flag? }")
      const k = readKnock(rest)
      if (k.fields.to !== folder) fail('shape', 'not for the folder asked for')
      return { kind: 'knock', time: value.time, ...('flag' in value && { flag: value.flag as number }), knock: k }
    })
    if (next(out, page, host)) return out
  }
}

/** Remove one of a folder's knocks (POST /v1/knocks/remove), with a signed remove request (removeRequest): its knock id is closed there for good. */
export async function removeKnock(host: string, request: Signed, how: Reach = {}): Promise<Outcome> {
  try {
    const res = await send(how.fetch ?? fetch, `${host}/v1/knocks/remove`, { method: 'POST', headers: { 'content-type': ENTRIES_TYPE }, body: new Blob([new Uint8Array(request.bytes)]), ...(how.redirect && { redirect: how.redirect }) })
    const answer = (await res.json().catch(() => ({ ok: false }))) as Omit<Outcome, 'host' | 'status'>
    return { host, status: res.status, ...answer, ok: res.ok && answer.ok }
  } catch (err) {
    return { host, status: 0, ok: false, error: 'unreachable', message: (err as Error).message }
  }
}

/** A knock opened, and the conversation it leads to as its host shows it. */
export type OpenedKnock = UnlockedKnock & { view: ConversationView }

/**
 * A knock from a folder's list, opened with the folder's knock secrets (a note's `knockKeys`), and the
 * conversation it leads to, read at the host the knock names. It counts when that conversation has a
 * start that counts and names that host (viewConversation), and the start lists the folder the knock
 * is for. Whoever locked it: the start says who started the conversation. Throws HostError `locked`
 * where it does not open, or leads to no such conversation.
 */
export async function openKnock(row: { knock: Knock }, knockKeys: Map<number, Uint8Array>, how: ReadHow & { profileOf: ProfileOf }): Promise<OpenedKnock> {
  const unlocked = await unlockKnock(row.knock, knockKeys)
  const { rows } = await readItems(unlocked.fields.host, unlocked.address, how)
  const view = await viewConversation(unlocked.fields.host, rows, unlocked.conversationKey, how.profileOf)
  if (!view.start) fail('locked', 'the conversation it leads to has no start that counts at the host it names')
  if (!view.members.includes(row.knock.fields.to)) fail('locked', 'the folder it is for is not a member of the conversation it leads to')
  return { ...unlocked, view }
}

const isObject = (v: unknown): v is { [key: string]: unknown } => v !== null && typeof v === 'object' && !Array.isArray(v)
const isWhole = (v: unknown, min: number): v is number => Number.isSafeInteger(v) && (v as number) >= min

/** A row's first block, the host's text, parsed; the rest of the row, as bytes and as blocks. */
function hostText(bytes: Uint8Array): { value: unknown; rest: Uint8Array; blocks: Uint8Array[] } {
  const [text, ...blocks] = readBlocks(bytes, 3) as [Uint8Array, Uint8Array, Uint8Array]
  return { value: parseText(text).value, rest: bytes.subarray(4 + text.length), blocks }
}

/** A page added to what was read: true when it ends the read. A page with rows moves the cursor forward, or the read ends with an error. */
function next<T>(out: { rows: T[]; cursor: number; refused: Page['refused'] }, page: { rows: T[]; cursor: number; refused: Page['refused'] }, host: string): boolean {
  out.rows.push(...page.rows)
  out.refused.push(...page.refused)
  if (!page.rows.length && !page.refused.length && page.cursor === out.cursor) return true
  if (page.cursor <= out.cursor) throw new Error(`${host} gave a cursor that does not move forward: ${page.cursor} after ${out.cursor}`)
  out.cursor = page.cursor
  return false
}

/** A host's refusal of a signed request, thrown as the HostError it names; any other answer that is not a 200, as an Error. */
async function refusal(res: Response, host: string): Promise<void> {
  if (res.ok) return
  const answer = (await res.json().catch(() => null)) as { error?: unknown; message?: unknown } | null
  if (typeof answer?.error === 'string' && (CODES as readonly string[]).includes(answer.error)) throw new HostError(answer.error as Code, String(answer.message ?? ''))
  throw new Error(`${host} answered ${res.status}`)
}

/** A host's answer to a request about one thing (a file, a knock to remove): ok, or why not. */
export type Outcome = { host: string; status: number; ok: boolean; error?: string; message?: string }

/**
 * Upload a file's bytes to each of a folder's hosts (PUT /v1/files/<sha256>), as `type`. A host
 * takes them only while a current entry it holds names them, by their hash, type and size
 * (fileOf): write that entry first. A locked file (lockFile) goes up as its locked bytes, of type
 * LOCKED_FILE_TYPE.
 */
export async function upload(hosts: string[], bytes: Uint8Array, type: string, how: WriteHow = {}): Promise<Outcome[]> {
  const name = fileOf(bytes, type)
  // A Blob, which fetch sends again after a 307 or 308: the first send detaches a Uint8Array's buffer.
  const body = new Blob([new Uint8Array(bytes)])
  return Promise.all(
    hosts.map(async (host): Promise<Outcome> => {
      try {
        const res = await send(how.fetch ?? fetch, `${host}/v1/files/${name.sha256}`, { method: 'PUT', headers: await writeHeaders(host, type, bytes, how), body, ...(how.redirect && { redirect: how.redirect }) })
        const answer = (await res.json().catch(() => ({ ok: false }))) as Omit<Outcome, 'host' | 'status'>
        return { host, status: res.status, ...answer, ok: res.ok && answer.ok }
      } catch (err) {
        return { host, status: 0, ok: false, error: 'unreachable', message: (err as Error).message }
      }
    }),
  )
}

/**
 * A file read, GET `url`, as the host answers it: the bytes, or a redirect to them. It follows at
 * most MAX_FILE_REDIRECTS redirects itself, each through the caller's fetch, so whatever that
 * fetch checks (refusing private addresses, say) it checks on every hop, and each to https, or
 * http on loopback, as a host's origin is; more, or one elsewhere, throws. Given `redirect:
 * 'error'`, a redirect is refused, as for any request.
 */
export async function getFile(url: string, how: Reach & { signal: AbortSignal }): Promise<Response> {
  const get = how.fetch ?? fetch
  if (how.redirect === 'error') return send(get, url, { signal: how.signal, redirect: 'error' })
  for (let hops = 0; ; hops++) {
    const res = await send(get, url, { signal: how.signal, redirect: 'manual' })
    // A browser hides where a redirect leads (an opaque redirect), so nothing here can check it:
    // there the read is sent once more, for the browser to follow under its own rules.
    if (res.type === 'opaqueredirect') return send(get, url, { signal: how.signal })
    const location = res.headers.get('location')
    if (!REDIRECT_STATUS.has(res.status) || location === null) return res
    await res.body?.cancel()
    if (hops === MAX_FILE_REDIRECTS) throw new Error(`${url} redirects again, after ${MAX_FILE_REDIRECTS} redirects`)
    const next = new URL(location, url)
    if (!isHttpsOrLoopback(next)) throw new Error(`${url} redirects to ${next.origin}, not https`)
    url = next.href
  }
}

/**
 * The bytes named by `sha256`, from the first of a folder's hosts that serves bytes with that hash;
 * null if none does. A host may answer with a redirect, which is followed as getFile says. A host
 * that serves other bytes, or more than `maxBytes` (MAX_FILE_READ when omitted), is skipped.
 */
export async function fetchFile(hosts: string[], name: string, options: { maxBytes?: number; timeout?: number } & Reach = {}): Promise<{ host: string; bytes: Uint8Array; type: string } | null> {
  for (const host of hosts) {
    try {
      const res = await getFile(`${host}/v1/files/${name}`, { ...options, signal: AbortSignal.timeout(options.timeout ?? READ_TIMEOUT_MS) })
      if (!res.ok) {
        await res.body?.cancel()
        continue
      }
      const bytes = await readBytes(res, options.maxBytes ?? MAX_FILE_READ)
      if (bytes && hex.encode(sha256(bytes)) === name) return { host, bytes, type: res.headers.get('content-type') ?? '' }
    } catch {
      // The next host.
    }
  }
  return null
}

/** A response's bytes, or null as soon as they pass `max`. */
async function readBytes(res: Response, max: number): Promise<Uint8Array | null> {
  if (!res.body) return new Uint8Array()
  const reader = res.body.getReader()
  const parts: Uint8Array[] = []
  let size = 0
  for (;;) {
    const { done, value } = await reader.read()
    if (done) return concat(...parts)
    size += value.length
    if (size > max) {
      await reader.cancel()
      return null
    }
    parts.push(value)
  }
}
