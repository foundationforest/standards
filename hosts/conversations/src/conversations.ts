// Conversations: a key, and the items added to it at one host (README.md, How it works).
//
// The conversation key is 32 random bytes (keys' newKey), and the one secret: whoever holds it finds,
// reads and writes the conversation. Its address is HKDF of the key with the text `address`; the
// knock id of a member's folder is HKDF of the key with `knock/<folder id>` (knocks.ts). The address
// alone opens nothing.
//
// An item on the wire is two blocks: its outside text, `{ v, address, files? }`, which is all a host
// reads, and its locked bytes, lockWith(the key, signed text). The signed text (signed.ts) is the
// start, `{ v, address, host, folder, key, time, members, continues? }`, or a message,
// `{ v, address, folder, key, time, body, files? }`, each with the access key's signature.
// `folder` and `key` name who signed; the start's `host` is the one host the conversation is at. The
// text names the address, so an item cannot be moved to another conversation.
//
// The host numbers each item and keeps the time it took it: that order is the conversation's, and that
// time the host's word. A reader's view of a conversation (viewConversation) is the start, the first
// item that opens and is a start, when it names the host the items were read from, and every item a
// member's key with `write-conversations` signed, taken by the host at or before that key's end,
// whose signed text, its signature aside, does not already count. A copy at another host counts for
// nothing: its start names the first.

import { check, hkdf, lockWith, openWith, sign } from '@foundationforest/keys'
import {
  type Body,
  type Entry,
  type FileName,
  HostError,
  type Json,
  KEY_ID,
  type LockedFile,
  VERSION,
  type Writer,
  blocks,
  bytesOf,
  canonical,
  checkFiles,
  checkLockedFiles,
  checkProfileSignature,
  checkValue,
  idBytesOf,
  isDelete,
  keysOf,
  lockedFileName,
  normalizeOrigin,
  readBlocks,
} from '@foundationforest/hosts'
import { base58, base64urlnopad as b64u } from '@scure/base'
import { fail } from './fail.ts'
import { type Signed, parseText, readSigned, signText } from './signed.ts'

const utf8 = (text: string): Uint8Array => new TextEncoder().encode(text)

/** The texts a conversation key gives its address and its knock ids by. Their bytes are part of every address and knock id. */
export const CONVERSATION_TEXT = { address: 'address', knock: (folder: string) => `knock/${folder}` } as const

/** A conversation's address: HKDF of its key with `address`, 32 bytes, in base58. */
export async function addressOf(key: Uint8Array): Promise<string> {
  return base58.encode(await hkdf(key, CONVERSATION_TEXT.address, 32))
}

/** The knock id of a member's folder for a conversation: HKDF of its key with `knock/<folder id>`, 32 bytes, in base58. */
export async function knockIdOf(key: Uint8Array, folder: string): Promise<string> {
  return base58.encode(await hkdf(key, CONVERSATION_TEXT.knock(folder), 32))
}

/** An item's outside text: all a host reads. */
export type ItemFields = { v: 1; address: string; files?: FileName[] }
/** An item as a host sees it: its outside fields and text, its locked bytes, and the item on the wire. */
export type Item = { fields: ItemFields; text: string; locked: Uint8Array; bytes: Uint8Array }

const isObject = (v: unknown): v is { [key: string]: unknown } => v !== null && typeof v === 'object' && !Array.isArray(v)
const ITEM_FIELDS = new Set(['v', 'address', 'files'])

/** Every rule of an item's outside text. Throws HostError. */
export function checkItemFields(value: unknown): asserts value is ItemFields {
  if (!isObject(value)) fail('shape', 'an item is an object')
  // The version first: a later version may have fields this one does not know.
  if (value.v !== VERSION) fail('version', 'v must be 1')
  for (const key of Object.keys(value)) if (!ITEM_FIELDS.has(key)) fail('shape', `unknown field ${key}`)
  if (!idBytesOf(value.address)) fail('shape', 'address is 32 bytes in base58')
  if ('files' in value) checkFiles(value.files, true)
}

function itemOf(fields: ItemFields, text: string, locked: Uint8Array): Item {
  return { fields, text, locked, bytes: blocks(utf8(text), locked) }
}

/** One item read off the wire: two blocks, its outside text canonical and every rule of it, its locked bytes not empty. Throws HostError. */
export function readItem(bytes: Uint8Array): Item {
  const [textBytes, locked] = readBlocks(bytes, 2) as [Uint8Array, Uint8Array]
  const { text, value } = parseText(textBytes)
  checkItemFields(value)
  if (!locked.length) fail('shape', 'an item carries locked bytes')
  return { fields: value, text, locked: new Uint8Array(locked), bytes: new Uint8Array(bytes) }
}

/** The start's fields: the conversation's host, the members by folder id, the starter's included, and the conversation it continues, if any. */
export type StartFields = { v: 1; address: string; host: string; folder: string; key: string; time: number; members: string[]; continues?: { host: string; conversationKey: string } }
/** A message's fields: any body, and the locked files it carries. */
export type MessageFields = { v: 1; address: string; folder: string; key: string; time: number; body: Body; files?: LockedFile[] }
/** An item opened: its kind, its fields, and its signed text. */
export type OpenedItem = { kind: 'start'; fields: StartFields; signed: Signed } | { kind: 'message'; fields: MessageFields; signed: Signed }

async function lockItem(key: Uint8Array, inside: { [key: string]: Json }, signWith: (bytes: Uint8Array) => Uint8Array, files?: LockedFile[]): Promise<Item> {
  const signed = signText(inside, signWith)
  const fields: ItemFields = { v: VERSION, address: inside.address as string, ...(files && { files: files.map(lockedFileName) }) }
  checkItemFields(fields)
  return itemOf(fields, canonical(fields), await lockWith(key, signed.bytes))
}

/**
 * The start: the first item. `host` is the one host the conversation is added at; `members` are
 * folder ids, the writer's own included; `continues` names an earlier conversation, by its host and
 * key, and hands it to every member listed.
 */
export async function startItem(writer: Writer, key: Uint8Array, host: string, members: string[], time: number, continues?: { host: string; key: Uint8Array }): Promise<Item> {
  const fields: { [key: string]: Json } = { v: VERSION, address: await addressOf(key), host, folder: writer.folder, key: writer.id, time, members: [...members] }
  if (continues) fields.continues = { host: continues.host, conversationKey: b64u.encode(continues.key) }
  checkInside(fields, fields.address as string, [])
  return lockItem(key, fields, (bytes) => sign(writer.key, bytes))
}

/** A message: any body, the apps' to agree, and any locked files (lockFile). */
export async function messageItem(writer: Writer, key: Uint8Array, body: Body, time: number, options: { files?: LockedFile[] } = {}): Promise<Item> {
  const fields: { [key: string]: Json } = { v: VERSION, address: await addressOf(key), folder: writer.folder, key: writer.id, time, body, ...(options.files && { files: options.files }) }
  checkInside(fields, fields.address as string, options.files?.map(lockedFileName) ?? [])
  return lockItem(key, fields, (bytes) => sign(writer.key, bytes), options.files)
}

const START_FIELDS = new Set(['v', 'address', 'host', 'folder', 'key', 'time', 'members', 'continues'])
const MESSAGE_FIELDS = new Set(['v', 'address', 'folder', 'key', 'time', 'body', 'files'])

/** Every rule of an item's signed text, for a conversation at `address` whose item names `outside` files. Throws HostError `locked`. */
function checkInside(value: { [key: string]: unknown }, address: string, outside: FileName[]): 'start' | 'message' {
  const kind = 'members' in value ? 'start' : 'message'
  if (value.v !== VERSION) fail('locked', 'v must be 1')
  for (const key of Object.keys(value)) if (!(kind === 'start' ? START_FIELDS : MESSAGE_FIELDS).has(key)) fail('locked', `a ${kind} has no field ${key}`)
  if (value.address !== address) fail('locked', 'it names another conversation')
  if (!idBytesOf(value.folder)) fail('locked', 'folder is a folder id')
  if (typeof value.key !== 'string' || !KEY_ID.test(value.key)) fail('locked', "key is an access key's id")
  if (!Number.isSafeInteger(value.time) || (value.time as number) < 0) fail('locked', 'time is whole milliseconds since 1970')
  if (kind === 'start') {
    if (typeof value.host !== 'string' || normalizeOrigin(value.host) !== value.host) fail('locked', 'host is an origin')
    const members = value.members
    if (!Array.isArray(members) || !members.length || !members.every((m) => idBytesOf(m))) fail('locked', 'members is a list of folder ids')
    if (new Set(members).size !== members.length) fail('locked', 'a member is listed once')
    if (!members.includes(value.folder)) fail('locked', 'the starter is a member')
    if ('continues' in value) {
      const c = value.continues
      if (!isObject(c) || Object.keys(c).length !== 2 || typeof c.host !== 'string' || normalizeOrigin(c.host) !== c.host || !bytesOf(c.conversationKey, 32)) fail('locked', 'continues is { host, conversationKey }')
    }
    if (outside.length) fail('locked', 'its files are not the ones its text names')
    return kind
  }
  if (!isObject(value.body)) fail('locked', 'a message has a body, an object')
  try {
    checkValue(value.body, 1)
  } catch (err) {
    fail('locked', (err as Error).message)
  }
  const inside = 'files' in value ? value.files : []
  if ('files' in value) {
    try {
      checkLockedFiles(value.files)
    } catch {
      fail('locked', 'its files are { sha256, type, size, key }')
    }
  }
  const named = inside as LockedFile[]
  if (named.length !== outside.length || named.some((f, i) => f.sha256 !== outside[i]!.sha256 || f.size !== outside[i]!.size)) fail('locked', 'its files are not the ones its text names')
  return kind
}

/**
 * An item opened with its conversation's key: what it locks is signed text naming this conversation,
 * a start or a message, with the files its outside text names. Its signature is checked against its
 * writer's profile entry (checkWriter, viewConversation). Throws HostError `locked`.
 */
export async function openItem(item: Item, key: Uint8Array): Promise<OpenedItem> {
  const address = await addressOf(key)
  if (item.fields.address !== address) fail('locked', 'it is not at this conversation’s address')
  let signed: Signed
  try {
    signed = readSigned(await openWith(key, item.locked))
  } catch {
    return fail('locked', 'the key does not open it, or what it holds is not signed text')
  }
  const kind = checkInside(signed.value, address, item.fields.files ?? [])
  return { kind, fields: signed.value, signed } as OpenedItem
}

/** Why an item does not count. */
export type IgnoredItem = 'locked' | 'start' | 'host' | 'member' | 'unlisted' | 'signature' | 'repeat'

/**
 * Whether signed text counts as its writer's: the profile entry given is its folder's, signed by its
 * main key and no delete; it lists the key the text names with `write-conversations`; the key had not
 * ended at `taken`, the host's time; and the signature checks. Null when it counts; else why not.
 */
export function checkWriter(signed: Signed, profile: Entry | null | undefined, taken: number): 'unlisted' | 'signature' | null {
  const { folder, key: id } = signed.value as { folder: string; key: string }
  if (!profile || profile.fields.folder !== folder || isDelete(profile) || !checkProfileSignature(profile)) return 'unlisted'
  const key = keysOf(profile.fields.body).find((k) => k.id === id && k.rights.includes('write-conversations'))
  if (!key || (key.end !== undefined && taken > key.end)) return 'unlisted'
  const publicKey = bytesOf(key.signing)
  return publicKey !== null && check(publicKey, signed.signed, signed.signature) ? null : 'signature'
}

/** An item as a page gives it: its number in the conversation, the host's time, and the item. */
export type ItemRow = { number: number; time: number; item: Item }
/** How a reader finds a folder's current profile entry: the app's own way (an index, the hosts it knows), checked here. */
export type ProfileOf = (folder: string) => Promise<Entry | null | undefined>

export type ConversationView = {
  address: string
  /** The start, when the first item that opens and is a start counts and names the host; else null, and nothing counts. */
  start: (ItemRow & { opened: OpenedItem & { kind: 'start' } }) | null
  /** The members the start lists. */
  members: string[]
  /** Every item that counts, the start first, in the host's order. */
  items: Array<ItemRow & { opened: OpenedItem }>
  /** Items that do not count, by number, with why. */
  ignored: Map<number, IgnoredItem>
  /** The profile entries each item was checked against, by folder: the app keeps them. */
  profiles: Map<string, Entry | null>
}

/**
 * A conversation as a reader takes it, from the rows it read at `host` and its key: the start is the
 * first item, in the host's order, that opens with the key and is a start, and counts only when it
 * names that host and its starter's key signed it (checkWriter); a second start counts for nothing,
 * nor does anything before the start. Then an item after it counts when its writer is a member,
 * checkWriter passes at the host's time, and its signed text, its signature aside, does not already
 * count. `profileOf` is asked once a folder. `before`, the view of the items read before these, for a
 * reader that reads only the items after its cursor: its start, and what it counted, carry over.
 */
export async function viewConversation(host: string, rows: ItemRow[], key: Uint8Array, profileOf: ProfileOf, before?: ConversationView): Promise<ConversationView> {
  const address = await addressOf(key)
  const origin = normalizeOrigin(host)
  const ignored = new Map<number, IgnoredItem>(before?.ignored)
  const profiles = new Map<string, Entry | null>()
  const profile = async (folder: string) => {
    if (!profiles.has(folder)) profiles.set(folder, (await profileOf(folder)) ?? null)
    return profiles.get(folder)
  }
  const opened: Array<ItemRow & { opened: OpenedItem }> = []
  for (const row of [...rows].sort((a, b) => a.number - b.number)) {
    try {
      opened.push({ ...row, opened: await openItem(row.item, key) })
    } catch (err) {
      if (!(err instanceof HostError)) throw err
      ignored.set(row.number, 'locked')
    }
  }
  const view: ConversationView = { address, start: before?.start ?? null, members: before?.members ?? [], items: [...(before?.items ?? [])], ignored, profiles }
  const first = before ? undefined : opened.find((r) => r.opened.kind === 'start')
  if (first) {
    // A copy read at another host than the start names counts for nothing.
    const why = (first.opened.fields as StartFields).host !== origin ? 'host' : checkWriter(first.opened.signed, await profile(first.opened.fields.folder), first.time)
    if (why) ignored.set(first.number, why)
    else {
      view.start = first as ConversationView['start']
      view.members = (first.opened.fields as StartFields).members
    }
  }
  // The signed text of each item that counts, its signature aside, carried over from `before`.
  const counted = new Set<string>(view.items.map((row) => row.opened.signed.text))
  for (const row of opened) {
    if (row === view.start) {
      view.items.push(row)
      continue
    }
    if (ignored.has(row.number)) continue
    // Only the start, and what comes after it, counts.
    if (!view.start || row.opened.kind === 'start' || row.number < view.start.number) {
      ignored.set(row.number, 'start')
      continue
    }
    const folder = row.opened.fields.folder
    if (!view.members.includes(folder)) {
      ignored.set(row.number, 'member')
      continue
    }
    const why = checkWriter(row.opened.signed, await profile(folder), row.time)
    if (why) ignored.set(row.number, why)
    else if (counted.has(row.opened.signed.text)) ignored.set(row.number, 'repeat')
    else {
      view.items.push(row)
      counted.add(row.opened.signed.text)
    }
  }
  if (before) view.profiles = new Map([...before.profiles, ...profiles])
  return view
}
