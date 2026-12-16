// Talking to hosts about conversations, over HTTP, with hosts' client underneath (its send, its
// halving, its paging): add items to a conversation and read them back; leave knocks, raise flags,
// list and remove a folder's knocks; open a knock to the conversation it leads to. Every item and
// knock read is checked here, whatever host it came from: a reader trusts no host.

import {
  CODES,
  ENTRIES_TYPE,
  type Entry,
  HostError,
  type Outcome,
  type Reach,
  type ReadHow,
  type Refused,
  type WriteHow,
  type WriteOutcome,
  type Writer,
  hostsOf,
  idBytesOf,
  readBlocks,
  readFolder,
  readPages,
  send,
  sendUnits,
} from '@foundationforest/hosts'
import { CONVERSATION_CODES } from './codes.ts'
import { type ConversationView, type Item, type ItemRow, type ProfileOf, readItem, viewConversation } from './conversations.ts'
import { fail } from './fail.ts'
import { type Flag, type Knock, type UnlockedKnock, flagsFor, knock, listRequest, readKnock, unlockKnock } from './knocks.ts'
import { type Signed, parseText } from './signed.ts'

/** Every code a host may answer a conversation's request with: hosts', and conversations' own. */
export const ALL_CODES: readonly string[] = [...CODES, ...CONVERSATION_CODES]

/** Add items to a conversation at its host (POST /v1/items): anyone may, and a host may charge. Each result taken carries the item's number there. */
export async function addItems(host: string, items: Item[], how: WriteHow = {}): Promise<WriteOutcome> {
  return (await sendUnits([host], '/v1/items', items.map((i) => i.bytes), how))[0]!
}

/** Leave knocks at each host (POST /v1/knocks): each of the hosts the folder they are for names. Anyone may, and a host may charge. */
export async function leaveKnocks(hosts: string[], knocks: Knock[], how: WriteHow = {}): Promise<WriteOutcome[]> {
  return sendUnits(hosts, '/v1/knocks', knocks.map((k) => k.bytes), how)
}

/** Raise flags at each host (POST /v1/flags): each of the hosts the folders they are for name. Anyone who knows a knock id may; it costs nothing. */
export async function raiseFlags(hosts: string[], flags: Flag[], how: Reach = {}): Promise<WriteOutcome[]> {
  return sendUnits(hosts, '/v1/flags', flags, { ...how, encode: (units) => ({ type: 'application/json', body: new TextEncoder().encode(JSON.stringify(units)) }) })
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

/** A ProfileOf that reads a folder's current profile entry at the hosts given, and at every host it names (hosts' readFolder). */
export function profileAt(hosts: string[], now: number, how: ReadHow = {}): ProfileOf {
  return async (folder) => (await readFolder(hosts, folder, now, { ...how, paths: [] })).profile
}

/** A conversation's items as its host gives them, after a cursor: each with its number there and the host's time. */
export type ItemPage = { rows: ItemRow[]; cursor: number; refused: Refused }

/**
 * A conversation's items at its host after a cursor (POST /v1/conversation, the address in the body,
 * not the URL), page by page, all within `timeout` ms (hosts' readPages). Each row is the host's
 * `{ number, time }`, then the item, checked: one at another address, or whose number is not above
 * the one before, is refused. The cursor is the last number.
 */
export async function readItems(host: string, address: string, options: { after?: number } & ReadHow = {}): Promise<ItemPage> {
  let last = options.after ?? 0
  const ask = (after: number, signal: AbortSignal) =>
    send(options.fetch ?? fetch, `${host}/v1/conversation`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ address, after }), signal, ...(options.redirect && { redirect: options.redirect }) })
  return readPages(host, ask, (bytes): ItemRow => {
    const { value, rest } = hostText(bytes)
    if (!isObject(value) || Object.keys(value).length !== 2 || !isWhole(value.number, 1) || !isWhole(value.time, 0)) fail('shape', "an item's row is { number, time }")
    const item = readItem(rest)
    if (item.fields.address !== address) fail('shape', 'not at the address asked for')
    if (value.number <= last) fail('shape', 'its number is not above the one before')
    last = value.number
    return { number: value.number, time: value.time, item }
  }, { ...options, codes: ALL_CODES })
}

/**
 * A row of a folder's knock list: a knock whole the first time it comes, with when the host took it
 * and its latest flag; after that, each time its flag rises, its knock id and flag time only.
 */
export type KnockRow = { kind: 'knock'; time: number; flag?: number; knock: Knock } | { kind: 'flag'; id: string; flag: number }
export type KnockPage = { rows: KnockRow[]; cursor: number; refused: Refused }

/**
 * A folder's knocks at a host after a cursor (POST /v1/knocks/list), page by page, each page with a
 * list request `writer` signs at `time` for the cursor it asks after (listRequest), which a host
 * takes for ten minutes either side of that time. Each knock is checked, and one for another folder
 * refused. Throws HostError where the host refuses a request.
 */
export async function listKnocks(host: string, writer: Writer, time: number, options: { after?: number } & ReadHow = {}): Promise<KnockPage> {
  const ask = (after: number, signal: AbortSignal) =>
    send(options.fetch ?? fetch, `${host}/v1/knocks/list`, { method: 'POST', headers: { 'content-type': ENTRIES_TYPE }, body: new Blob([new Uint8Array(listRequest(writer, time, after).bytes)]), signal, ...(options.redirect && { redirect: options.redirect }) })
  return readPages(host, ask, (bytes): KnockRow => {
    const { value, rest, blocks } = hostText(bytes)
    if (isObject(value) && 'knock' in value) {
      if (Object.keys(value).length !== 2 || !idBytesOf(value.knock) || !isWhole(value.flag, 0) || blocks.some((b) => b.length)) fail('shape', "a flag's row is { knock, flag }, then two empty blocks")
      return { kind: 'flag', id: value.knock as string, flag: value.flag }
    }
    if (!isObject(value) || Object.keys(value).some((f) => f !== 'time' && f !== 'flag') || !isWhole(value.time, 0) || ('flag' in value && !isWhole(value.flag, 0))) fail('shape', "a knock's row is { time, flag? }")
    const k = readKnock(rest)
    if (k.fields.to !== writer.folder) fail('shape', 'not for the folder asked for')
    return { kind: 'knock', time: value.time, ...('flag' in value && { flag: value.flag as number }), knock: k }
  }, { ...options, codes: ALL_CODES })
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
