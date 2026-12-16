// The test host, with conversations: hosts' test host (`@foundationforest/hosts/test-host`) and the
// six requests conversations adds, exported on its own subpath,
// `@foundationforest/conversations/test-host`. Node only. Like hosts', it holds what it takes in
// memory and chooses nothing of its own: it takes any number of items or knocks, refuses nothing by
// its own choice, keeps every conversation, and answers a page whole unless a test sets `page`. It
// takes knocks in, and checks list and remove requests, with the package's own intake checks
// (intake.ts). A folder that leaves it, or is deleted at its profile, takes its knocks with it; their
// ids, once closed, stay closed.

import type { ServerResponse } from 'node:http'
import { type Answer, type Here, HostError, type Result, blocks, refusal, splitUnits } from '@foundationforest/hosts'
import { type Paths, TestHost as HostsTestHost, hostRow, namesFile, sendJson, sendResults, sendRows } from '@foundationforest/hosts/test-host'
import { sha256 } from '@noble/hashes/sha2.js'
import { hex } from '@scure/base'
import { type Item, readItem } from './conversations.ts'
import { type KnockHere, checkKnockIn, checkKnocksRequest } from './intake.ts'
import { type Knock, type KnocksRequestFields, checkFlag } from './knocks.ts'

/** An item held: its number in its conversation, when this host took it, and the item. */
type HeldItem = { number: number; time: number; item: Item }
/** A knock held: when this host took it and its place then, its place now (moved by each flag), and its latest flag. */
type HeldKnock = { knock: Knock; time: number; taken: number; seq: number; flag?: number }
/** A row of a knock list: the knock whole, or its flag only. */
export type ListRow = { held: HeldKnock; whole: boolean }

export class TestHost extends HostsTestHost {
  /** Every conversation it holds, by address, its items in order; and each item's number, by the hash of its bytes. */
  private readonly conversations = new Map<string, HeldItem[]>()
  private readonly numbers = new Map<string, number>()
  /** The knocks it holds, by folder, then by knock id; and the knock ids closed, by folder. */
  private readonly knocks = new Map<string, Map<string, HeldKnock>>()
  private readonly closed = new Map<string, Set<string>>()
  private knockSeq = 0

  /** This host as the intake checks ask it: hosts' lookups, and the knocks it holds and closed. */
  protected override here(): Here & KnockHere {
    return {
      ...super.here(),
      holdsKnock: (folder, knock) => this.knocks.get(folder)?.has(knock) ?? false,
      closed: (folder, knock) => this.closed.get(folder)?.has(knock) ?? false,
    }
  }

  /** A folder that has left, or is deleted at its profile, drops its knocks; their ids stay closed. */
  protected override dropped(folder: string): void {
    this.knocks.delete(folder)
  }

  /** Whether an item this host holds names this file, with this type and size when given. */
  protected override names(sha256: string, type?: string, size?: number): boolean {
    return [...this.conversations.values()].some((items) => items.some((h) => namesFile(h.item.fields.files, sha256, type, size)))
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
    const here = this.here()
    return splitUnits(bytes, 2).map((one, i) => ({ i, ...this.leaveKnock(one, here) }))
  }

  private leaveKnock(bytes: Uint8Array, here: KnockHere): Answer {
    const k = checkKnockIn(bytes, here)
    if ('ok' in k) return k
    const held = this.knocks.get(k.fields.to) ?? new Map<string, HeldKnock>()
    this.knocks.set(k.fields.to, held)
    const seq = ++this.knockSeq
    held.set(k.fields.knock, { knock: k, time: here.now, taken: seq, seq })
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
    return checkKnocksRequest(bytes, request, this.here())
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

  protected override paths(): Paths {
    return {
      ...super.paths(),
      '/v1/items': ['POST'],
      '/v1/conversation': ['POST'],
      '/v1/knocks': ['POST'],
      '/v1/flags': ['POST'],
      '/v1/knocks/list': ['POST'],
      '/v1/knocks/remove': ['POST'],
    }
  }

  protected override async respond(path: string, body: Uint8Array, payment: string | undefined, res: ServerResponse): Promise<void> {
    switch (path) {
      case '/v1/conversation': {
        const asked = readConversationAsk(new TextDecoder().decode(body))
        if (!asked) return void res.writeHead(400).end()
        const page = this.readItems(asked.address, asked.after)
        return sendRows(res, page.cursor, page.items.map((h) => hostRow({ number: h.number, time: h.time }, h.item.bytes)))
      }
      case '/v1/knocks/list': {
        const r = this.knocksRequest(body, 'list')
        if (!('value' in r)) return sendJson(res, 400, r)
        const page = this.listKnocks(r.value.folder, r.value.after)
        const row = ({ held, whole }: ListRow) =>
          whole ? hostRow({ time: held.time, ...(held.flag !== undefined && { flag: held.flag }) }, held.knock.bytes) : hostRow({ knock: held.knock.fields.knock, flag: held.flag! }, blocks(new Uint8Array(), new Uint8Array()))
        return sendRows(res, page.cursor, page.rows.map(row))
      }
      case '/v1/knocks/remove': {
        const r = this.knocksRequest(body, 'remove')
        if (!('value' in r)) return sendJson(res, 400, r)
        this.removeKnock(r.value.folder, r.value.knock!)
        return sendJson(res, 200, { ok: true })
      }
      case '/v1/items':
      case '/v1/knocks':
      case '/v1/flags':
        break
      default:
        return super.respond(path, body, payment, res)
    }
    let results: Result[]
    try {
      if (path === '/v1/flags') {
        let flags: unknown
        try {
          flags = JSON.parse(new TextDecoder().decode(body))
        } catch {
          return void res.writeHead(400).end()
        }
        if (!Array.isArray(flags)) return void res.writeHead(400).end()
        results = await this.raiseFlags(flags)
      } else results = await (path === '/v1/items' ? this.addItems(body, payment) : this.leaveKnocks(body, payment))
    } catch (err) {
      // Blocks that do not add up.
      if (!(err instanceof HostError)) throw err
      return void res.writeHead(400).end()
    }
    sendResults(res, results)
  }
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
