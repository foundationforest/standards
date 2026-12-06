// A minimal host, for hosts' own tests only and never exported: the host API (README.md, Hosts) and
// nothing more. It holds what it takes in memory and chooses nothing of its own: it takes any size,
// any number of entries and any file type, refuses nothing by its own choice, and answers a page
// whole unless a test sets `page`. It knows its own origin, as a host knows it from its settings:
// given, or its loopback address once it listens. Each write is given its request's
// `forest-payment` header, which this host ignores. A host someone runs, with its storage and its
// choices, is a product, and lives outside the standard.

import { type IncomingMessage, type Server, type ServerResponse, createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { sha256 } from '@noble/hashes/sha2.js'
import { bytesOf, concat, hex } from '../src/bytes.ts'
import type { Result } from '../src/client.ts'
import { type Entry, MAX_FUTURE_MS, PATH, PROFILE_PATH, checkProfileSignature, checkSignedBy, isDelete, isNewer, readEntry, splitEntries } from '../src/entry.ts'
import { HostError } from '../src/fail.ts'
import { isMediaType } from '../src/files.ts'
import { checkUpdate, hostsOf, keysOf, startOf } from '../src/profile.ts'
import { type View, viewFolder } from '../src/view.ts'

type Row = { seq: number; entry: Entry }
type Answer = Omit<Result, 'i'>
type Page = { entries: Entry[]; cursor: number }

const FILE_PATH = /^\/v1\/files\/([0-9a-f]{64})$/

const refusal = (err: unknown, id?: string): Answer => ({ ...(id && { id }), ok: false, error: err instanceof HostError ? err.code : 'invalid', message: (err as Error).message })

export class TestHost {
  /** Where it listens, once it does. */
  url = ''
  /** Its own origin: what a profile entry names it by. */
  origin: string
  /** How many entries a page holds: every one, unless a test says otherwise. */
  page = Infinity
  private readonly now: () => number
  /** What it holds, in the order taken: only what counts, one entry a path. */
  private rows: Row[] = []
  private readonly files = new Map<string, { type: string; bytes: Uint8Array }>()
  private seq = 0
  private server?: Server

  constructor(options: { now?: () => number; origin?: string } = {}) {
    this.now = options.now ?? Date.now
    this.origin = options.origin ?? ''
  }

  // ------------------------------------------------------------------------------------------
  // Entries: Taking an entry in, in the host API's order.

  /** Entries back to back, as a request carries them. Throws HostError `shape` where the blocks do not add up. */
  async accept(bytes: Uint8Array, payment?: string): Promise<Result[]> {
    const now = this.now()
    return splitEntries(bytes).map((one, i) => ({ i, ...this.acceptOne(one, now) }))
  }

  private acceptOne(bytes: Uint8Array, now: number): Answer {
    let e: Entry
    try {
      e = readEntry(bytes)
    } catch (err) {
      return refusal(err)
    }
    const refuse = (error: string, message: string): Answer => ({ id: e.id, ok: false, error, message })
    if (e.fields.time > now + MAX_FUTURE_MS) return refuse('future', 'dated more than ten minutes ahead')
    if (this.rows.some((r) => r.entry.id === e.id)) return { id: e.id, ok: true, message: 'already here' }
    const { folder, path } = e.fields
    const profile = this.profileOf(folder)
    if (path === PROFILE_PATH) {
      if (!checkProfileSignature(e)) return refuse('signature', 'the main key it names did not sign it')
      if (profile) {
        if (!isNewer(e, profile)) return refuse('older', 'a newer profile entry is already here')
        try {
          checkUpdate(profile, e)
        } catch (err) {
          return refusal(err, e.id)
        }
      }
      this.take(e)
      return { id: e.id, ok: true }
    }
    const body = profile?.fields.body
    if (!profile || !hostsOf(body).includes(this.origin)) return refuse('elsewhere', profile ? "the folder's profile entry here does not name this host" : 'no profile entry for this folder here')
    const key = keysOf(body).find((k) => k.id === e.fields.key && k.rights.includes('write'))
    if (!key || key.end !== undefined) return refuse('unlisted', 'the profile entry here lists no such key with write, not ended')
    if (!checkSignedBy(e, bytesOf(key.signing)!)) return refuse('signature', 'the key it names did not sign it')
    if (e.fields.time < startOf(body)) return refuse('older', 'dated before the folder started again')
    const held = this.rows.find((r) => r.entry.fields.folder === folder && r.entry.fields.path === path)?.entry
    if (held && !isNewer(e, held)) return refuse('older', 'a newer version is already here')
    this.take(e)
    return { id: e.id, ok: true }
  }

  /** Take an entry in, then drop what no longer counts: what it replaces, and what its folder's view leaves out. */
  private take(e: Entry): void {
    this.rows.push({ seq: ++this.seq, entry: e })
    const folder = e.fields.folder
    const view = viewFolder(folder, this.held(folder), this.now())
    const counting = new Set([...view.current.values()].map((c) => c.id))
    this.rows = this.rows.filter((r) => r.entry.fields.folder !== folder || counting.has(r.entry.id))
    for (const name of this.files.keys()) if (!this.named(name)) this.files.delete(name)
  }

  private profileOf(folder: string): Entry | undefined {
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

  /** Whether a current entry this host holds names this file, with this type and size when given. */
  private named(sha256: string, type?: string, size?: number): boolean {
    return this.rows.some((r) => !isDelete(r.entry) && (r.entry.fields.files ?? []).some((f) => f.sha256 === sha256 && (type === undefined || (f.type === type && f.size === size))))
  }

  async upload(name: string, type: string, bytes: Uint8Array, payment?: string): Promise<Answer> {
    if (!isMediaType(type)) return { ok: false, error: 'shape', message: 'content-type is a media type, type/subtype in lower case' }
    if (!this.named(name)) return { ok: false, error: 'unnamed', message: 'no current entry here names these bytes' }
    if (!this.named(name, type, bytes.length)) return { ok: false, error: 'shape', message: 'no current entry here names these bytes with this type and size' }
    if (hex.encode(sha256(bytes)) !== name) return { ok: false, error: 'hash', message: 'the bytes do not hash to their name' }
    if (this.files.has(name)) return { ok: true, message: 'already here' }
    this.files.set(name, { type, bytes })
    return { ok: true }
  }

  /** A file's bytes, while a current entry names them. */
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
    const url = URL.parse(req.url ?? '/', 'http://host.invalid')
    if (!url) return void res.writeHead(400).end()
    const file = FILE_PATH.exec(url.pathname)?.[1]
    const methods = url.pathname === '/v1/entries' ? ['GET', 'POST'] : url.pathname === '/v1/folder' ? ['POST'] : file ? ['GET', 'PUT'] : []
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
      const after = url.searchParams.get('after')
      const asked = after === null ? 0 : Number(after)
      if (!Number.isSafeInteger(asked) || asked < 0) return void res.writeHead(400).end()
      return sendEntries(res, this.read({ after: asked }))
    }
    if (url.pathname === '/v1/folder') {
      const asked = readAsk(new TextDecoder().decode(body))
      if (!asked) return void res.writeHead(400).end()
      return sendEntries(res, this.read(asked))
    }
    let results: Result[]
    try {
      results = await this.accept(body, payment)
    } catch {
      return void res.writeHead(400).end()
    }
    res.writeHead(200, { 'content-type': 'application/x-ndjson' }).end(results.map((r) => JSON.stringify(r) + '\n').join(''))
  }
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

function sendJson(res: ServerResponse, status: number, value: object) {
  res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(value))
}

function sendEntries(res: ServerResponse, out: Page) {
  res.writeHead(200, { 'content-type': 'application/octet-stream', 'forest-cursor': String(out.cursor) }).end(concat(...out.entries.map((e) => e.bytes)))
}

async function readBody(req: IncomingMessage): Promise<Uint8Array> {
  const chunks: Uint8Array[] = []
  for await (const chunk of req) chunks.push(chunk as Uint8Array)
  return concat(...chunks)
}
