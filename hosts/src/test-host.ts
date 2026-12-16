// The test host: the host API (README.md, Hosts) and nothing more, exported on its own subpath,
// `@foundationforest/hosts/test-host`, for any service or app to test against, and for hosts' own
// tests. Node only: it listens with node:http, so the package's root carries none of it. It holds
// what it takes in memory and chooses nothing of its own: it takes any size, any number of entries
// and any file type, refuses nothing by its own choice, answers a page whole unless a test sets
// `page`, and is never busy unless a test sets `busy`. It takes entries in with the package's own
// intake checks (intake.ts). It knows its own origin, as a host knows it from its settings: given,
// or its loopback address once it listens; with neither, it throws rather than take anything, since
// it would hold no folder. Each write is given its request's `forest-payment` header, which this host
// ignores. A host someone runs, with its storage and its choices, is a
// product, and lives outside the standard.
//
// A package built on hosts adds its own requests by extending it (hosts/conversations/): `paths` and
// `respond` for the requests, `here` for what its checks ask, `names` for the files what it holds
// names, and `dropped` for what it drops with a folder.

import { type IncomingMessage, type Server, type ServerResponse, createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { sha256 } from '@noble/hashes/sha2.js'
import { concat, hex, utf8 } from './bytes.ts'
import { canonical } from './canonical.ts'
import type { Result } from './client.ts'
import { type Entry, PATH, PROFILE_PATH, isDelete, readEntry, splitEntries } from './entry.ts'
import { HostError } from './fail.ts'
import { type FileName, isMediaType } from './files.ts'
import { type Answer, type Here, checkEntryIn, holds as holdsFolder, refusal } from './intake.ts'
import { blocks } from './signed.ts'
import { type View, viewFolder } from './view.ts'

type Row = { seq: number; entry: Entry }
type Page = { entries: Entry[]; cursor: number }
/** The host API's paths, each with the methods it takes. */
export type Paths = { [path: string]: string[] }

const FILE_PATH = /^\/v1\/files\/([0-9a-f]{64})$/

export class TestHost {
  /** Where it listens, once it does. */
  url = ''
  /** Its own origin: what a profile entry names it by. */
  origin: string
  /** How many entries a page holds: every one, unless a test says otherwise. */
  page = Infinity
  /**
   * Busy, when a test sets it: the next request is answered 503 with this Retry-After, in seconds,
   * before its body is read, and `busy` is cleared.
   */
  busy?: number
  protected readonly now: () => number
  /** What it holds, in the order taken: only what counts, one entry a path. */
  private rows: Row[] = []
  private readonly files = new Map<string, { type: string; bytes: Uint8Array }>()
  private seq = 0
  private server?: Server

  constructor(options: { now?: () => number; origin?: string } = {}) {
    this.now = options.now ?? Date.now
    this.origin = options.origin ?? ''
  }

  /** Its origin; with none it holds no folder, so it throws rather than take anything and drop it. */
  private own(): string {
    if (!this.origin) throw new Error('the test host has no origin: give it one, or listen first')
    return this.origin
  }

  /** Whether it holds a folder: the profile entry it has for the folder names it. */
  holds(folder: string): boolean {
    return holdsFolder(this.profileOf(folder), this.own())
  }

  /** This host as the intake checks ask it: its clock now, its origin, and lookups into what it holds. */
  protected here(): Here {
    return {
      now: this.now(),
      origin: this.own(),
      profile: (folder) => this.profileOf(folder),
      holdsEntry: (id) => this.rows.some((r) => r.entry.id === id),
      entryAt: (folder, path) => this.rows.find((r) => r.entry.fields.folder === folder && r.entry.fields.path === path)?.entry,
    }
  }

  // ------------------------------------------------------------------------------------------
  // Entries: Taking an entry in, in the host API's order.

  /** Entries back to back, as a request carries them. Throws HostError `shape` where the blocks do not add up. */
  async accept(bytes: Uint8Array, payment?: string): Promise<Result[]> {
    const here = this.here()
    return splitEntries(bytes).map((one, i) => ({ i, ...this.acceptOne(one, here) }))
  }

  private acceptOne(bytes: Uint8Array, here: Here): Answer {
    let e: Entry
    try {
      e = readEntry(bytes)
    } catch (err) {
      return refusal(err)
    }
    const answer = checkEntryIn(e, here)
    if (answer) return answer
    this.take(e)
    return { id: e.id, ok: true }
  }

  /**
   * Take an entry in, then drop what no longer counts: what it replaces, and what its folder's view
   * leaves out. A folder it does not hold, its profile entry here a delete or one that does not name
   * this host, keeps that profile entry and nothing else: it stays so an older one cannot come back.
   */
  private take(e: Entry): void {
    this.rows.push({ seq: ++this.seq, entry: e })
    const folder = e.fields.folder
    const view = viewFolder(folder, this.held(folder), this.now())
    const counting = new Set([...view.current.values()].map((c) => c.id))
    this.rows = this.rows.filter((r) => r.entry.fields.folder !== folder || counting.has(r.entry.id))
    if (!this.holds(folder)) {
      const profile = this.profileOf(folder)
      this.rows = this.rows.filter((r) => r.entry.fields.folder !== folder || r.entry === profile)
      this.dropped(folder)
    }
    for (const name of this.files.keys()) if (!this.named(name)) this.files.delete(name)
  }

  /** What else a folder this host does not hold drops: nothing here; a package built on hosts drops its own. */
  protected dropped(_folder: string): void {}

  protected profileOf(folder: string): Entry | undefined {
    return this.rows.find((r) => r.entry.fields.folder === folder && r.entry.fields.path === PROFILE_PATH)?.entry
  }

  /** What it holds for a folder. */
  held(folder: string): Entry[] {
    return this.rows.filter((r) => r.entry.fields.folder === folder).map((r) => r.entry)
  }

  /** Entries in the order taken, after a cursor; one folder's, and only the paths asked under it, if asked. */
  read(options: { after?: number; folder?: string; paths?: string[] } = {}): Page {
    const after = options.after ?? 0
    const asked = (path: string) => !options.paths || options.paths.some((p) => path === p || path.startsWith(p + '/'))
    const rows = this.rows.filter((r) => r.seq > after && (options.folder === undefined || r.entry.fields.folder === options.folder) && asked(r.entry.fields.path))
    const page = rows.slice(0, this.page)
    return { entries: page.map((r) => r.entry), cursor: page.at(-1)?.seq ?? after }
  }

  /** This host's view of a folder, from what it holds. */
  view(folder: string, now = this.now()): View {
    return viewFolder(folder, this.held(folder), now)
  }

  // ------------------------------------------------------------------------------------------
  // Files: Taking a file in.

  /**
   * Whether a current entry of a folder this host holds, or anything else it holds (`names`), names
   * this file, with this type and size when given. The profile entry of a folder it does not hold
   * names none: the host keeps that entry and nothing else.
   */
  private named(sha256: string, type?: string, size?: number): boolean {
    const names = (e: Entry) => !isDelete(e) && namesFile(e.fields.files, sha256, type, size) && this.holds(e.fields.folder)
    return this.rows.some((r) => names(r.entry)) || this.names(sha256, type, size)
  }

  /** Whether anything this host holds besides entries names this file: nothing here; a package built on hosts adds its own. */
  protected names(_sha256: string, _type?: string, _size?: number): boolean {
    return false
  }

  async upload(name: string, type: string, bytes: Uint8Array, payment?: string): Promise<Answer> {
    if (!isMediaType(type)) return { ok: false, error: 'shape', message: 'content-type is a media type, type/subtype in lower case' }
    if (!this.named(name)) return { ok: false, error: 'unnamed', message: 'no current entry of a folder this host holds names these bytes' }
    if (!this.named(name, type, bytes.length)) return { ok: false, error: 'shape', message: 'no current entry of a folder this host holds names these bytes with this type and size' }
    if (hex.encode(sha256(bytes)) !== name) return { ok: false, error: 'hash', message: 'the bytes do not hash to their name' }
    if (this.files.has(name)) return { ok: true, message: 'already here' }
    this.files.set(name, { type, bytes })
    return { ok: true }
  }

  /** A file's bytes, while a current entry of a folder this host holds names them. */
  async fetchFile(name: string): Promise<{ type: string; bytes: Uint8Array } | undefined> {
    return this.named(name) ? this.files.get(name) : undefined
  }

  // ------------------------------------------------------------------------------------------
  // HTTP

  async listen(): Promise<string> {
    this.server = createServer((req, res) => {
      this.handle(req, res).catch(() => {
        if (!res.headersSent) res.writeHead(500).end()
      })
    })
    await new Promise<void>((resolve) => this.server!.listen(0, '127.0.0.1', resolve))
    this.url = `http://127.0.0.1:${(this.server.address() as AddressInfo).port}`
    this.origin ||= this.url
    return this.url
  }

  async close(): Promise<void> {
    if (!this.server) return
    this.server.closeAllConnections()
    await new Promise<void>((resolve) => this.server!.close(() => resolve()))
  }

  private async handle(req: IncomingMessage, res: ServerResponse) {
    if (this.busy !== undefined) {
      const after = this.busy
      this.busy = undefined
      return void res.writeHead(503, { 'retry-after': String(after) }).end()
    }
    const url = URL.parse(req.url ?? '/', 'http://host.invalid')
    if (!url) return void res.writeHead(400).end()
    const file = FILE_PATH.exec(url.pathname)?.[1]
    const methods = file ? ['GET', 'PUT'] : (this.paths()[url.pathname] ?? [])
    if (!methods.length) return void res.writeHead(404).end()
    if (!methods.includes(req.method ?? '')) return void res.writeHead(405, { allow: methods.join(', ') }).end()
    const body = await readBody(req)
    const payment = req.headers['forest-payment'] as string | undefined

    if (file && req.method === 'GET') {
      const held = await this.fetchFile(file)
      if (!held) return void res.writeHead(404).end()
      return void res.writeHead(200, { 'content-type': held.type, 'content-length': held.bytes.length }).end(held.bytes)
    }
    if (file) {
      const answer = await this.upload(file, (req.headers['content-type'] ?? '').trim(), body, payment)
      return sendJson(res, answer.ok ? 200 : 400, answer)
    }
    if (req.method === 'GET') {
      const after = afterOf(url)
      if (after === undefined) return void res.writeHead(400).end()
      return sendEntries(res, this.read({ after }))
    }
    return this.respond(url.pathname, body, payment, res)
  }

  /** The paths this host answers, each with its methods; a file's path takes GET and PUT. */
  protected paths(): Paths {
    return { '/v1/entries': ['GET', 'POST'], '/v1/folder': ['POST'] }
  }

  /** A POST to one of `paths`, with its body and payment: hosts' own are a folder's read and entries. */
  protected async respond(path: string, body: Uint8Array, payment: string | undefined, res: ServerResponse): Promise<void> {
    if (path === '/v1/folder') {
      const asked = readAsk(new TextDecoder().decode(body))
      if (!asked) return void res.writeHead(400).end()
      return sendEntries(res, this.read(asked))
    }
    let results: Result[]
    try {
      results = await this.accept(body, payment)
    } catch (err) {
      // Blocks that do not add up.
      if (!(err instanceof HostError)) throw err
      return void res.writeHead(400).end()
    }
    sendResults(res, results)
  }
}

/** A URL's `after`: 0 when absent, else a whole number from 0; undefined for anything else. */
function afterOf(url: URL): number | undefined {
  const after = url.searchParams.get('after')
  const asked = after === null ? 0 : Number(after)
  return Number.isSafeInteger(asked) && asked >= 0 ? asked : undefined
}

/** Whether a list of files names this one, with this type and size when given. */
export function namesFile(files: FileName[] | undefined, sha256: string, type?: string, size?: number): boolean {
  return (files ?? []).some((f) => f.sha256 === sha256 && (type === undefined || (f.type === type && f.size === size)))
}

/** A page's row: the host's own text in one block, then the rest of the row. */
export function hostRow(value: { [key: string]: number | string }, rest: Uint8Array): Uint8Array {
  return concat(blocks(utf8(canonical(value))), rest)
}

/** A page of rows, with its cursor. */
export function sendRows(res: ServerResponse, cursor: number, rows: Uint8Array[]) {
  res.writeHead(200, { 'content-type': 'application/octet-stream', 'forest-cursor': String(cursor) }).end(concat(...rows))
}

/** A folder read's body: `{ folder, paths?, after? }` and nothing else, or undefined. */
function readAsk(body: string): { folder: string; paths?: string[]; after: number } | undefined {
  let value: unknown
  try {
    value = JSON.parse(body)
  } catch {
    return undefined
  }
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return undefined
  const { folder, paths, after = 0, ...rest } = value as { [key: string]: unknown }
  if (Object.keys(rest).length || typeof folder !== 'string' || !Number.isSafeInteger(after) || (after as number) < 0) return undefined
  if (paths !== undefined && (!Array.isArray(paths) || !paths.every((p) => typeof p === 'string' && PATH.test(p)))) return undefined
  return { folder, after: after as number, ...(paths !== undefined && { paths: paths as string[] }) }
}

export function sendJson(res: ServerResponse, status: number, value: object) {
  res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(value))
}

function sendEntries(res: ServerResponse, out: Page) {
  res.writeHead(200, { 'content-type': 'application/octet-stream', 'forest-cursor': String(out.cursor) }).end(concat(...out.entries.map((e) => e.bytes)))
}

/** NDJSON, one result a line: a write's answer. */
export function sendResults(res: ServerResponse, results: Result[]) {
  res.writeHead(200, { 'content-type': 'application/x-ndjson' }).end(results.map((r) => JSON.stringify(r) + '\n').join(''))
}

async function readBody(req: IncomingMessage): Promise<Uint8Array> {
  const chunks: Uint8Array[] = []
  for await (const chunk of req) chunks.push(chunk as Uint8Array)
  return concat(...chunks)
}
