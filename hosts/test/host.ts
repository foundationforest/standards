// A minimal host, for hosts' own tests only and never exported: the host API (README.md, Hosts) and
// nothing more, its eleven requests. It holds what it takes in memory and chooses nothing of its own:
// it takes any size, any number of entries, items or knocks and any file type, refuses nothing by its
// own choice, keeps every conversation, and answers a page whole unless a test sets `page`. It knows its own origin, as a host knows it from its settings:
// given, or its loopback address once it listens. Each write, an entry's, a file's, an item's or a
// knock's, is given its request's `forest-payment` header, which this host ignores. A host someone runs, with its storage and its
// choices, is a product, and lives outside the standard.

import { type IncomingMessage, type Server, type ServerResponse, createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { check } from '@foundationforest/keys'
import { sha256 } from '@noble/hashes/sha2.js'
import { bytesOf, concat, hex, u32, utf8 } from '../src/bytes.ts'
import { canonical } from '../src/canonical.ts'
import type { Result } from '../src/client.ts'
import { type Item, readItem } from '../src/conversations.ts'
import { type Entry, MAX_FUTURE_MS, PATH, PROFILE_PATH, checkProfileSignature, checkSignedBy, isDelete, isNewer, readEntry, splitEntries } from '../src/entry.ts'
import { HostError } from '../src/fail.ts'
import { type FileName, isMediaType } from '../src/files.ts'
import { type Knock, type KnocksRequestFields, REQUEST_WINDOW_MS, checkFlag, readKnock, readKnocksRequest } from '../src/knocks.ts'
import { checkUpdate, hostsOf, keysOf, knockOf, startOf } from '../src/profile.ts'
import { blocks, splitUnits } from '../src/signed.ts'
import { type View, viewFolder } from '../src/view.ts'

type Row = { seq: number; entry: Entry }
type Answer = Omit<Result, 'i'>
type Page = { entries: Entry[]; cursor: number }
/** An item held: its number in its conversation, when this host took it, and the item. */
type HeldItem = { number: number; time: number; item: Item }
/** A knock held: when this host took it and its place then, its place now (moved by each flag), and its latest flag. */
type HeldKnock = { knock: Knock; time: number; taken: number; seq: number; flag?: number }
/** A row of a knock list: the knock whole, or its flag only. */
export type ListRow = { held: HeldKnock; whole: boolean }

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
  /** Every conversation it holds, by address, its items in order; and each item's number, by the hash of its bytes. */
  private readonly conversations = new Map<string, HeldItem[]>()
  private readonly numbers = new Map<string, number>()
  /** The knocks it holds, by folder, then by knock id; and the knock ids closed, by folder. */
  private readonly knocks = new Map<string, Map<string, HeldKnock>>()
  private readonly closed = new Map<string, Set<string>>()
  private knockSeq = 0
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
      // A delete at `profile` drops the folder's knocks; their ids stay closed.
      if (isDelete(e)) this.knocks.delete(folder)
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

  /** Whether a current entry or an item this host holds names this file, with this type and size when given. */
  private named(sha256: string, type?: string, size?: number): boolean {
    const names = (files: FileName[] = []) => files.some((f) => f.sha256 === sha256 && (type === undefined || (f.type === type && f.size === size)))
    return this.rows.some((r) => !isDelete(r.entry) && names(r.entry.fields.files)) || [...this.conversations.values()].some((items) => items.some((h) => names(h.item.fields.files)))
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
  // Conversations: Taking an item in.

  /** Items back to back, as a request carries them. Throws HostError `shape` where the blocks do not add up. */
  async addItems(bytes: Uint8Array, payment?: string): Promise<Result[]> {
    const now = this.now()
    return splitUnits(bytes, 2).map((one, i) => ({ i, ...this.addItem(one, now) }))
  }

  private addItem(bytes: Uint8Array, now: number): Answer {
    let item: Item
    try {
      item = readItem(bytes)
    } catch (err) {
      return refusal(err)
    }
    const hash = hex.encode(sha256(item.bytes))
    const number = this.numbers.get(hash)
    if (number !== undefined) return { number, ok: true, message: 'already here' }
    const items = this.conversations.get(item.fields.address) ?? []
    this.conversations.set(item.fields.address, items)
    items.push({ number: items.length + 1, time: now, item })
    this.numbers.set(hash, items.length)
    return { number: items.length, ok: true }
  }

  /** A conversation's items after a cursor, in order; the cursor is the last number. */
  readItems(address: string, after = 0): { items: HeldItem[]; cursor: number } {
    const items = (this.conversations.get(address) ?? []).filter((h) => h.number > after).slice(0, this.page)
    return { items, cursor: items.at(-1)?.number ?? after }
  }

  // ------------------------------------------------------------------------------------------
  // Knocks and flags: Taking a knock in, Raising a flag, Listing and removing knocks.

  /** Knocks back to back, as a request carries them. Throws HostError `shape` where the blocks do not add up. */
  async leaveKnocks(bytes: Uint8Array, payment?: string): Promise<Result[]> {
    const now = this.now()
    return splitUnits(bytes, 2).map((one, i) => ({ i, ...this.leaveKnock(one, now) }))
  }

  private leaveKnock(bytes: Uint8Array, now: number): Answer {
    let k: Knock
    try {
      k = readKnock(bytes)
    } catch (err) {
      return refusal(err)
    }
    const { to, knock: id, count } = k.fields
    const profile = this.profileOf(to)
    if (!profile || !hostsOf(profile.fields.body).includes(this.origin)) return { ok: false, error: 'elsewhere', message: profile ? "the folder's profile entry here does not name this host" : 'no profile entry for this folder here' }
    const listed = knockOf(profile.fields.body)
    if (listed?.key === undefined) return { ok: false, error: 'closed', message: 'the folder takes no knocks: its profile entry lists no knock key' }
    if (this.closed.get(to)?.has(id)) return { ok: false, error: 'closed', message: 'this knock id was removed here' }
    const held = this.knocks.get(to) ?? new Map<string, HeldKnock>()
    this.knocks.set(to, held)
    if (held.has(id)) return { ok: true, message: 'already here' }
    if (count !== listed.count) return { ok: false, error: 'count', message: `the profile entry here lists knock key ${listed.count}` }
    const seq = ++this.knockSeq
    held.set(id, { knock: k, time: now, taken: seq, seq })
    return { ok: true }
  }

  /** Flags, as a request lists them: each raised on the knock it names, which moves to the end of its folder's list. */
  async raiseFlags(flags: unknown[]): Promise<Result[]> {
    const now = this.now()
    return flags.map((flag, i): Result => {
      try {
        checkFlag(flag)
      } catch (err) {
        return { i, ...refusal(err) }
      }
      if (this.closed.get(flag.to)?.has(flag.knock)) return { i, ok: false, error: 'closed', message: 'this knock id was removed here' }
      const held = this.knocks.get(flag.to)?.get(flag.knock)
      if (!held) return { i, ok: false, error: 'unknown', message: 'no knock with this id for this folder here' }
      held.flag = now
      held.seq = ++this.knockSeq
      return { i, ok: true }
    })
  }

  /**
   * A signed list or remove request, checked in the host API's order: its fields, then its time,
   * then the folder's profile entry here, the key it lists, and the signature. The request, or why not.
   */
  knocksRequest(bytes: Uint8Array, request: 'list' | 'remove'): { value: KnocksRequestFields } | Answer {
    let r: ReturnType<typeof readKnocksRequest>
    try {
      r = readKnocksRequest(bytes)
    } catch (err) {
      return refusal(err)
    }
    const { value } = r
    if (value.request !== request) return { ok: false, error: 'shape', message: `this takes a ${request} request` }
    if (Math.abs(value.time - this.now()) > REQUEST_WINDOW_MS) return { ok: false, error: 'time', message: 'dated more than ten minutes from this host’s clock' }
    const profile = this.profileOf(value.folder)
    if (!profile) return { ok: false, error: 'elsewhere', message: 'no profile entry for this folder here' }
    const key = keysOf(profile.fields.body).find((k) => k.id === value.key && k.rights.includes('read-conversations'))
    if (!key || key.end !== undefined) return { ok: false, error: 'unlisted', message: 'the profile entry here lists no such key with read-conversations, not ended' }
    let signed = false
    try {
      signed = check(bytesOf(key.signing)!, r.signed, r.signature)
    } catch {
      // Not a full signature.
    }
    if (!signed) return { ok: false, error: 'signature', message: 'the key it names did not sign it' }
    return r
  }

  /** A folder's knock list after a cursor: each knock taken after it whole, each only flagged after it as its flag. */
  listKnocks(folder: string, after = 0): { rows: ListRow[]; cursor: number } {
    const held = [...(this.knocks.get(folder)?.values() ?? [])].filter((h) => h.seq > after).sort((a, b) => a.seq - b.seq).slice(0, this.page)
    return { rows: held.map((h) => ({ held: h, whole: h.taken > after })), cursor: held.at(-1)?.seq ?? after }
  }

  /** Drop a folder's knock, held or not, and close its id here for good. */
  removeKnock(folder: string, id: string): void {
    this.knocks.get(folder)?.delete(id)
    const closed = this.closed.get(folder) ?? new Set<string>()
    this.closed.set(folder, closed.add(id))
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
    const methods = file ? ['GET', 'PUT'] : (ROUTES[url.pathname] ?? [])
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
    const after = afterOf(url)
    if (after === undefined) return void res.writeHead(400).end()
    if (req.method === 'GET') return sendEntries(res, this.read({ after }))
    switch (url.pathname) {
      case '/v1/folder': {
        const asked = readAsk(new TextDecoder().decode(body))
        if (!asked) return void res.writeHead(400).end()
        return sendEntries(res, this.read(asked))
      }
      case '/v1/conversation': {
        const asked = readConversationAsk(new TextDecoder().decode(body))
        if (!asked) return void res.writeHead(400).end()
        const page = this.readItems(asked.address, asked.after)
        return sendRows(res, page.cursor, page.items.map((h) => concat(hostBlock({ number: h.number, time: h.time }), h.item.bytes)))
      }
      case '/v1/knocks/list': {
        const r = this.knocksRequest(body, 'list')
        if (!('value' in r)) return sendJson(res, 400, r)
        const page = this.listKnocks(r.value.folder, after)
        const row = ({ held, whole }: ListRow) =>
          whole ? concat(hostBlock({ time: held.time, ...(held.flag !== undefined && { flag: held.flag }) }), held.knock.bytes) : concat(hostBlock({ knock: held.knock.fields.knock, flag: held.flag! }), u32(0), u32(0))
        return sendRows(res, page.cursor, page.rows.map(row))
      }
      case '/v1/knocks/remove': {
        const r = this.knocksRequest(body, 'remove')
        if (!('value' in r)) return sendJson(res, 400, r)
        this.removeKnock(r.value.folder, r.value.knock!)
        return sendJson(res, 200, { ok: true })
      }
    }
    let results: Result[]
    try {
      if (url.pathname === '/v1/flags') {
        const flags = JSON.parse(new TextDecoder().decode(body)) as unknown
        if (!Array.isArray(flags)) throw new Error('flags are a list')
        results = await this.raiseFlags(flags)
      } else results = await (url.pathname === '/v1/items' ? this.addItems(body, payment) : url.pathname === '/v1/knocks' ? this.leaveKnocks(body, payment) : this.accept(body, payment))
    } catch {
      return void res.writeHead(400).end()
    }
    res.writeHead(200, { 'content-type': 'application/x-ndjson' }).end(results.map((r) => JSON.stringify(r) + '\n').join(''))
  }
}

/** The host API's paths, each with the methods it takes; a file's path takes GET and PUT. */
const ROUTES: { [path: string]: string[] } = {
  '/v1/entries': ['GET', 'POST'],
  '/v1/folder': ['POST'],
  '/v1/items': ['POST'],
  '/v1/conversation': ['POST'],
  '/v1/knocks': ['POST'],
  '/v1/flags': ['POST'],
  '/v1/knocks/list': ['POST'],
  '/v1/knocks/remove': ['POST'],
}

/** A URL's `after`: 0 when absent, else a whole number from 0; undefined for anything else. */
function afterOf(url: URL): number | undefined {
  const after = url.searchParams.get('after')
  const asked = after === null ? 0 : Number(after)
  return Number.isSafeInteger(asked) && asked >= 0 ? asked : undefined
}

/** A conversation read's body: `{ address, after? }` and nothing else, or undefined. */
function readConversationAsk(body: string): { address: string; after: number } | undefined {
  let value: unknown
  try {
    value = JSON.parse(body)
  } catch {
    return undefined
  }
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return undefined
  const { address, after = 0, ...rest } = value as { [key: string]: unknown }
  if (Object.keys(rest).length || typeof address !== 'string' || !Number.isSafeInteger(after) || (after as number) < 0) return undefined
  return { address, after: after as number }
}

/** A row's first block: the host's own text. */
function hostBlock(value: { [key: string]: number | string }): Uint8Array {
  return blocks(utf8(canonical(value)))
}

function sendRows(res: ServerResponse, cursor: number, rows: Uint8Array[]) {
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
