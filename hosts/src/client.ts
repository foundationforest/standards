// Talking to hosts over HTTP: write entries and read them back; upload and fetch files. Every entry
// read is checked here, and every file's bytes hashed, whatever host they came from: a reader trusts
// no host. A file read follows a host's redirects itself, a few at most, each through the caller's
// fetch (getFile).
//
// How many entries a request or a page holds is each host's choice, and this handles any: a request
// a host finds too big is sent again in halves (sendUnits), and a page is read row by row, however
// long (readPages). How large an entry or a file to take is each host's own choice, and each
// reader's: this skips what is larger than it is told to take, MAX_ENTRY_READ and MAX_FILE_READ
// unless told otherwise. A host that answers busy is waited on, a short while at most, and sent the
// same request once more (send). A package built on hosts (hosts/conversations/) sends and reads its own
// requests with these.

import { sha256 } from '@noble/hashes/sha2.js'
import { concat, hex, readU32 } from './bytes.ts'
import { CODES } from './codes.ts'
import { type Entry, readEntry } from './entry.ts'
import { HostError } from './fail.ts'
import { fileOf } from './files.ts'
import { isHttpsOrLoopback } from './profile.ts'
import { type View, viewFolder } from './view.ts'

/**
 * A host's answer to one unit of a request, an entry or what a package built on hosts sends: its
 * place in the request, the entry's id there (or the number a package's unit was given), and why not
 * if not taken, with, on a refusal, the host's own `payment` field when it gives one (README.md,
 * Payment).
 */
export type Result = { i: number; id?: string; number?: number; ok: boolean; error?: string; message?: string; payment?: unknown }
/** What to read: after a cursor; one folder's, and only the paths asked under it, if asked. */
export type ReadOptions = { after?: number; folder?: string; paths?: string[] }
/** What one host made of a write: its status and its results; or, where it could not be reached, status 0 and `unreachable`, with why. */
export type WriteOutcome = { host: string; status: number; results: Result[]; error?: string; message?: string }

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
  return sendUnits(hosts, '/v1/entries', entries.map((e) => e.bytes), how)
}

/**
 * One POST to `path` at each host, the same units to each, as `encode` carries them (blocks back to
 * back unless told otherwise); one a host finds too big, again in halves (post). A host that cannot
 * be reached does not stop the others: its outcome says `unreachable`.
 */
export async function sendUnits<T = Uint8Array>(hosts: string[], path: string, units: T[], how: WriteHow & { encode?: Encode<T> } = {}): Promise<WriteOutcome[]> {
  const encode = how.encode ?? (joinBytes as unknown as Encode<T>)
  return Promise.all(
    hosts.map(async (host): Promise<WriteOutcome> => {
      try {
        return { host, ...(await post(host, path, units, encode, how)) }
      } catch (err) {
        return { host, status: 0, results: [], error: 'unreachable', message: (err as Error).message }
      }
    }),
  )
}

/** How a request carries its units: its content type and its bytes. */
export type Encode<T> = (units: T[]) => { type: string; body: Uint8Array }
const joinBytes: Encode<Uint8Array> = (units) => ({ type: ENTRIES_TYPE, body: concat(...units) })

/**
 * One request through `get`. A host that answers busy, 503 with Retry-After in whole seconds, has
 * done nothing with it (README.md, Hosts), so after that wait, when it is MAX_BUSY_WAIT_MS or less,
 * the same request goes once more, its payment header included; the request's signal, if any, ends
 * the wait too. Any other answer, a longer wait, or busy again, is given as it is.
 */
export async function send(get: typeof fetch, url: string, init: RequestInit): Promise<Response> {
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

/** What a reader refused: each row's size, and the code it was refused with. */
export type Refused = Array<{ size: number; reason: string }>
/** What a paged read gave: its rows, the cursor after the last, and the rows it refused. */
export type Rows<T> = { rows: T[]; cursor: number; refused: Refused }
export type Page = { entries: Entry[]; cursor: number; refused: Refused }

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
  const signal = options.signal ?? AbortSignal.timeout(options.timeout ?? READ_TIMEOUT_MS)
  const { rows, cursor, refused } = await rowsOf(await askEntries(host, options.after ?? 0, signal, options), host, options.maxBytes ?? MAX_ENTRY_READ, entryReader(options.folder))
  return { entries: rows, cursor, refused }
}

/** The request for a page of entries after `after`: one folder's, or everyone's. */
function askEntries(host: string, after: number, signal: AbortSignal, options: Omit<ReadOptions, 'after'> & ReadHow): Promise<Response> {
  const how = { signal, ...(options.redirect && { redirect: options.redirect }) }
  const get = options.fetch ?? fetch
  return options.folder !== undefined
    ? send(get, `${host}/v1/folder`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ folder: options.folder, ...(options.paths && { paths: options.paths }), after }), ...how })
    : send(get, `${host}/v1/entries?after=${after}`, how)
}

/** A row read as an entry, and refused where it is not the folder's asked for. */
const entryReader = (folder: string | undefined) => (bytes: Uint8Array) => {
  const e = readEntry(bytes)
  if (folder !== undefined && e.fields.folder !== folder) throw new HostError('shape', 'not in the folder asked for')
  return e
}

/**
 * An answer's rows, each read by `read`, with its cursor; a row `read` throws HostError on, or
 * larger than `max`, is refused, by its code. An answer that is not a 200 throws: a HostError where
 * its JSON names one of `codes` (CODES unless told otherwise), else an Error. Anything else `read`
 * throws is a bug, and is thrown too.
 */
export async function rowsOf<T>(res: Response, host: string, max: number, read: (bytes: Uint8Array) => T | Promise<T>, codes: readonly string[] = CODES): Promise<Rows<T>> {
  if (!res.ok) {
    const answer = (await res.json().catch(() => null)) as { error?: unknown; message?: unknown } | null
    if (typeof answer?.error === 'string' && codes.includes(answer.error)) throw new HostError(answer.error, String(answer.message ?? ''))
    throw new Error(`${host} answered ${res.status}`)
  }
  const cursor = cursorOf(res, host)
  const rows: T[] = []
  const refused: Refused = []
  for await (const { bytes, size } of readRows(res, max)) {
    try {
      if (bytes === null) throw new HostError('size', 'larger than this reader takes')
      rows.push(await read(bytes))
    } catch (err) {
      if (!(err instanceof HostError)) throw err
      refused.push({ size, reason: err.code })
    }
  }
  return { rows, cursor, refused }
}

/**
 * Every page a host gives after a cursor (`after`, 0 when omitted), all within `timeout` ms: `ask`
 * sends the request for the page after a cursor, and rowsOf reads it, each row by `read`. A page
 * with rows must move the cursor forward, and an empty one at the cursor ends the read; a host whose
 * cursor stands still or goes back ends it with an error.
 */
export async function readPages<T>(
  host: string,
  ask: (after: number, signal: AbortSignal) => Promise<Response>,
  read: (bytes: Uint8Array) => T | Promise<T>,
  options: { after?: number; maxBytes?: number; timeout?: number; codes?: readonly string[] } = {},
): Promise<Rows<T>> {
  const signal = AbortSignal.timeout(options.timeout ?? READ_TIMEOUT_MS)
  const out: Rows<T> = { rows: [], cursor: options.after ?? 0, refused: [] }
  for (;;) {
    const page = await rowsOf(await ask(out.cursor, signal), host, options.maxBytes ?? MAX_ENTRY_READ, read, options.codes)
    out.rows.push(...page.rows)
    out.refused.push(...page.refused)
    if (!page.rows.length && !page.refused.length && page.cursor === out.cursor) return out
    if (page.cursor <= out.cursor) throw new Error(`${host} gave a cursor that does not move forward: ${page.cursor} after ${out.cursor}`)
    out.cursor = page.cursor
  }
}

/**
 * A response's rows, three blocks each (an entry; or, for a package built on hosts, the host's text
 * then a unit of two blocks), as they arrive, so a page of any length is read without holding more than one row. A row over `max`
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

/** Everything a host holds (for one folder, if asked), page by page, all within `timeout` ms (readPages). */
export async function readAll(host: string, options: Omit<ReadOptions, 'after'> & ReadHow = {}): Promise<Page> {
  const { rows, cursor, refused } = await readPages(host, (after, signal) => askEntries(host, after, signal, options), entryReader(options.folder), options)
  return { entries: rows, cursor, refused }
}

/**
 * A folder as its hosts show it: the hosts given, then every host its current profile entry names,
 * until no new one turns up; only `paths`, and the profile entry, when asked. A host that fails is
 * skipped, so the others still count, and listed in `failed` with why. What a host served that the
 * reader refused, larger than it takes or of a later version, is listed in `refused`, by host, with
 * its size and code: a folder whose profile entry was refused reads as no folder, and `refused` says
 * why.
 */
export async function readFolder(hosts: string[], folder: string, now: number, how: ReadHow & { paths?: string[] } = {}): Promise<View & { failed: Array<{ host: string; error: string }>; refused: Array<{ host: string; size: number; reason: string }> }> {
  const read = new Set<string>()
  const found: Entry[] = []
  const failed: Array<{ host: string; error: string }> = []
  const refused: Array<{ host: string; size: number; reason: string }> = []
  const paths = how.paths && [...new Set(['profile', ...how.paths])]
  for (let next = hosts; next.length; ) {
    for (const host of next) {
      read.add(host)
      try {
        const page = await readAll(host, { ...how, folder, ...(paths && { paths }) })
        found.push(...page.entries)
        refused.push(...page.refused.map((r) => ({ host, ...r })))
      } catch (err) {
        failed.push({ host, error: (err as Error).message })
      }
    }
    next = viewFolder(folder, found, now).hosts.filter((h) => !read.has(h))
  }
  return { ...viewFolder(folder, found, now), failed, refused }
}

/** A host's answer to a request about one thing (a file, or what a package built on hosts asks): ok, or why not, with the host's own `payment` field when it gives one; or, where it could not be reached, status 0 and `unreachable`, with why. */
export type Outcome = { host: string; status: number; ok: boolean; error?: string; message?: string; payment?: unknown }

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
