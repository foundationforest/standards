// Knocks and flags: how a member finds a conversation, and hears of news in it (README.md, Knocks
// and flags).
//
// A knock tells one member's folder a conversation is there. On the wire it is two blocks: its
// outside text, `{ v, to, knock, count }`, all the folder's host reads, and its locked bytes, locked
// (keys' lock) to the folder's knock key of that count: canonical text, `{ v, host, conversationKey }`,
// with no signature. Its knock id is HKDF of the conversation key with `knock/<folder id>`
// (conversations.ts), so every member works it out for every other, the folder's host cannot tell
// which conversation it is for, and the key inside ties the outside's folder and knock id to it. A
// knock counts only when the start it leads to counts, names the knock's host and lists the folder
// (client.ts, openKnock): the start says who started the conversation, who is in it and where, so a
// signature on the knock would prove nothing more.
//
// A flag says "news at this time": a request naming the folder and the knock id, unsigned, since
// knowing the knock id is all it needs. A key with `read-conversations` lists the folder's knocks, and
// removes one, with a request it signs: `{ v, folder, key, time, request: "list", after }`, or
// `{ v, folder, key, time, request: "remove", knock }`. The list's cursor is inside what is signed, as
// every read's is inside its body: a copy of a request reads the page it asked for, and no other.

import { ENCRYPTION_KEY_LENGTH, KNOCK_SECRET_LENGTH, knockKeyFrom, lock, open, sign } from '@foundationforest/keys'
import {
  type Entry,
  type Json,
  KEY_ID,
  VERSION,
  type Writer,
  blocks,
  bytesOf,
  canonical,
  fromUtf8,
  idBytesOf,
  isDelete,
  knockOf,
  normalizeOrigin,
  parseCanonical,
  readBlocks,
} from '@foundationforest/hosts'
import { base64urlnopad as b64u } from '@scure/base'
import { addressOf, knockIdOf } from './conversations.ts'
import { fail } from './fail.ts'
import { type Signed, parseText, readSigned, signText } from './signed.ts'

const utf8 = (text: string): Uint8Array => new TextEncoder().encode(text)

/** A knock's outside text: all a host reads. */
export type KnockFields = { v: 1; to: string; knock: string; count: number }
/** A knock as a host sees it: its outside fields and text, its locked bytes, and the knock on the wire. */
export type Knock = { fields: KnockFields; text: string; locked: Uint8Array; bytes: Uint8Array }
/** What a knock locks: the conversation's host and key. */
export type KnockInside = { v: 1; host: string; conversationKey: string }
/** A knock opened with the folder's knock secret of its count: what it locks, and the conversation it leads to. */
export type UnlockedKnock = { fields: KnockInside; conversationKey: Uint8Array; address: string }

const isObject = (v: unknown): v is { [key: string]: unknown } => v !== null && typeof v === 'object' && !Array.isArray(v)
const isCount = (v: unknown): v is number => Number.isSafeInteger(v) && (v as number) >= 1
const OUTSIDE = ['v', 'to', 'knock', 'count']
const INSIDE = ['v', 'host', 'conversationKey']

/** Every rule of a knock's outside text. Throws HostError. */
export function checkKnockFields(value: unknown): asserts value is KnockFields {
  if (!isObject(value)) fail('shape', 'a knock is an object')
  // The version first: a later version may have fields this one does not know.
  if (value.v !== VERSION) fail('version', 'v must be 1')
  for (const key of Object.keys(value)) if (!OUTSIDE.includes(key)) fail('shape', `unknown field ${key}`)
  if (!idBytesOf(value.to)) fail('shape', 'to is a folder id')
  if (!idBytesOf(value.knock)) fail('shape', 'knock is a knock id: 32 bytes in base58')
  if (!isCount(value.count)) fail('shape', "count is a knock key's count: a whole number from 1")
}

/** One knock read off the wire: two blocks, its outside text canonical and every rule of it, its locked bytes not empty. Throws HostError. */
export function readKnock(bytes: Uint8Array): Knock {
  const [textBytes, locked] = readBlocks(bytes, 2) as [Uint8Array, Uint8Array]
  const { text, value } = parseText(textBytes)
  checkKnockFields(value)
  if (!locked.length) fail('shape', 'a knock carries locked bytes')
  return { fields: value, text, locked: new Uint8Array(locked), bytes: new Uint8Array(bytes) }
}

/**
 * A knock for a member's folder, from its current profile entry: the conversation's host and key,
 * locked to the knock key it lists, of its count. It names no sender and carries no signature: anyone
 * who holds the conversation key may knock a member. The same knock goes to every host the folder
 * names. Throws HostError `closed` where the profile entry lists no knock key with a public key.
 */
export async function knock(key: Uint8Array, host: string, profile: Entry): Promise<Knock> {
  const to = profile.fields.folder
  const knockKey = isDelete(profile) ? null : knockOf(profile.fields.body)
  const publicKey = knockKey?.key === undefined ? null : bytesOf(knockKey.key, ENCRYPTION_KEY_LENGTH)
  if (!knockKey || !publicKey) fail('closed', 'the folder takes no knocks: its profile entry lists no knock key')
  if (normalizeOrigin(host) !== host) fail('shape', 'host is an origin')
  const inside: KnockInside = { v: VERSION, host, conversationKey: b64u.encode(key) }
  const fields: KnockFields = { v: VERSION, to, knock: await knockIdOf(key, to), count: knockKey.count }
  const text = canonical(fields)
  const locked = await lock([publicKey], utf8(canonical(inside)))
  return { fields, text, locked, bytes: blocks(utf8(text), locked) }
}

/**
 * A knock opened with the folder's knock secrets, by count (a note's `knockKeys`): canonical text,
 * `{ v, host, conversationKey }`, whose key gives the knock id its outside names for the folder its
 * outside names. Whether the conversation it leads to counts is openKnock's (client.ts). Throws
 * HostError `locked`.
 */
export async function unlockKnock(k: Knock, knockKeys: Map<number, Uint8Array>): Promise<UnlockedKnock> {
  const secret = knockKeys.get(k.fields.count)
  if (!secret || secret.length !== KNOCK_SECRET_LENGTH) fail('locked', `no knock secret ${k.fields.count} to open it with`)
  let v: Json
  try {
    v = parseCanonical(fromUtf8(await open(await knockKeyFrom(secret), k.locked)))
  } catch {
    return fail('locked', 'the knock key does not open it, or what it holds is not canonical text')
  }
  if (!isObject(v) || Object.keys(v).length !== INSIDE.length || Object.keys(v).some((f) => !INSIDE.includes(f)) || v.v !== VERSION) fail('locked', 'a knock holds { v, host, conversationKey }')
  const conversationKey = bytesOf(v.conversationKey, 32)
  if (!conversationKey) fail('locked', 'conversationKey is 32 bytes in base64url')
  if (typeof v.host !== 'string' || normalizeOrigin(v.host) !== v.host) fail('locked', 'host is an origin')
  if ((await knockIdOf(conversationKey, k.fields.to)) !== k.fields.knock) fail('locked', 'its knock id is not the one its conversation key gives this folder')
  return { fields: v as KnockInside, conversationKey, address: await addressOf(conversationKey) }
}

/** A flag: the folder and the knock id whose flag to raise. */
export type Flag = { to: string; knock: string }

/** Every rule of a flag. Throws HostError `shape`. */
export function checkFlag(value: unknown): asserts value is Flag {
  if (!isObject(value) || Object.keys(value).length !== 2 || !idBytesOf(value.to) || !idBytesOf(value.knock)) fail('shape', 'a flag is { to, knock }: a folder id and a knock id')
}

/** The flag of each folder's knock for a conversation. */
export async function flagsFor(key: Uint8Array, folders: string[]): Promise<Flag[]> {
  return Promise.all(folders.map(async (to) => ({ to, knock: await knockIdOf(key, to) })))
}

/**
 * A host takes a signed list or remove request dated within this many ms of its clock, either way:
 * room for clocks a few minutes apart. Since the window runs both ways, a request works for up to
 * twice this, twenty minutes, so a copied one stops working within that, and one list request serves
 * every poll from the same cursor for as long.
 */
export const REQUEST_WINDOW_MS = 600_000

/** A request to list or remove a folder's knocks, as signed: which folder, which access key, when, and what: the page after a cursor, or the knock to remove. */
export type KnocksRequestFields = { v: 1; folder: string; key: string; time: number; request: 'list' | 'remove'; after?: number; knock?: string }
const REQUEST = ['v', 'folder', 'key', 'time', 'request', 'after', 'knock']

/** A request to list the folder's knocks after a cursor (0, the start, when omitted), signed by a key with `read-conversations`. A host takes it within REQUEST_WINDOW_MS of its clock. */
export function listRequest(writer: Writer, time: number, after = 0): Signed {
  return signText({ v: VERSION, folder: writer.folder, key: writer.id, time, request: 'list', after }, (bytes) => sign(writer.key, bytes))
}

/** A request to remove one of the folder's knocks, by its knock id, signed by a key with `read-conversations`. */
export function removeRequest(writer: Writer, knockId: string, time: number): Signed {
  return signText({ v: VERSION, folder: writer.folder, key: writer.id, time, request: 'remove', knock: knockId }, (bytes) => sign(writer.key, bytes))
}

/**
 * A list or remove request read off the wire: signed text and every rule of its fields. Its time,
 * key and signature are the host's to check against its clock and the folder's profile entry.
 * Throws HostError.
 */
export function readKnocksRequest(bytes: Uint8Array): Signed & { value: KnocksRequestFields } {
  const signed = readSigned(bytes)
  const v = signed.value
  // The version first: a later version may have fields this one does not know.
  if (v.v !== VERSION) fail('version', 'v must be 1')
  for (const key of Object.keys(v)) if (!REQUEST.includes(key)) fail('shape', `unknown field ${key}`)
  if (!idBytesOf(v.folder)) fail('shape', 'folder is a folder id')
  if (typeof v.key !== 'string' || !KEY_ID.test(v.key)) fail('key', "key is an access key's id: 32 lower-case hex characters")
  if (!Number.isSafeInteger(v.time) || (v.time as number) < 0) fail('time', 'time is whole milliseconds since 1970')
  if (v.request === 'list') {
    if ('knock' in v) fail('shape', 'a list request names no knock')
    if (!Number.isSafeInteger(v.after) || (v.after as number) < 0) fail('shape', 'a list request gives after, the cursor: a whole number from 0')
  } else if (v.request === 'remove') {
    if ('after' in v) fail('shape', 'a remove request gives no cursor')
    if (!idBytesOf(v.knock)) fail('shape', 'a remove request names a knock id')
  } else fail('shape', 'request is list or remove')
  return signed as Signed & { value: KnocksRequestFields }
}
