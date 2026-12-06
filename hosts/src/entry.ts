// An entry: one signed version of one path in one folder. On the wire it is three blocks, each its
// length in 4 bytes, big-endian, and then its bytes:
//
//   the text            canonical JSON, UTF-8: { v, folder, path, time, key | main, body?, locked?, files? }
//   the locked bytes    empty unless the entry is locked
//   the signature
//
// What is signed is the first two blocks with their lengths, and the entry's id is the SHA-256 of
// that. Raw bytes travel beside the text, never as text: turning them into text would add a third to
// their size. The text stays readable as it is.
//
// The entry at `profile` is the main key's, signed with keys' signMain, and names the main key's
// public key in `main`, so a reader checks it, and a delete there, with nothing else: the key's
// fingerprint is the folder id. Every other entry is an access key's, signed with keys' sign, and
// names the key by its id in `key`; its public keys are in the folder's profile entry, so whether it
// counts, and its signature, are checked against that (view.ts). An entry says what it is by its own
// fields, `folder` and `path`, so its signature is never something else's.

import { sha256 } from '@noble/hashes/sha2.js'
import { MAIN_PUBLIC_KEY_LENGTH, check, checkMain, fingerprintOf, sign, signMain, type AccessKey, type MainKey } from '@foundationforest/keys'
import { b64u, base58, concat, fromUtf8, hex, idBytesOf, bytesOf, readU32, u32, utf8 } from './bytes.ts'
import { type Json, canonical, checkValue, parseCanonical } from './canonical.ts'
import { fail } from './fail.ts'
import { type FileName, checkFiles } from './files.ts'
import { type ProfileBody, checkProfileBody } from './profile.ts'

export const VERSION = 1
/** Hosts refuse, and readers hold back, entries dated further ahead than this. */
export const MAX_FUTURE_MS = 10 * 60 * 1000
/** The path of a folder's profile entry: the one entry every host reads, written by the main key only. */
export const PROFILE_PATH = 'profile'
/** The first segment of every proof's path. */
export const PROOF_SEGMENT = 'proof'

export type Body = { [key: string]: Json }

/** An entry's text, as fields. */
export type Fields = {
  v: 1
  /** The folder id: the main key's fingerprint, in base58. */
  folder: string
  path: string
  /** Whole milliseconds since 1970, the writer's. */
  time: number
  /** The id of the access key that signed: every entry's but the profile entry's. */
  key?: string
  /** The main key's public key, 64 bytes in base64url: the profile entry's only. */
  main?: string
  /** The body; none is a delete, unless the entry is locked. */
  body?: Body
  /** A locked entry's: the count of the folder key it is locked with. */
  locked?: number
  /** The files the entry names, which its hosts keep. */
  files?: FileName[]
}

/** An entry as read or made: its fields, its blocks, what was signed, its id and its bytes. */
export type Entry = {
  fields: Fields
  /** The text, canonical JSON. */
  text: string
  /** The locked bytes: empty unless the entry is locked. */
  locked: Uint8Array
  signature: Uint8Array
  /** The first two blocks with their lengths: what the signature signs. */
  signed: Uint8Array
  /** The SHA-256 of what was signed, lowercase hex. */
  id: string
  /** The entry on the wire: all three blocks. */
  bytes: Uint8Array
}

/** An access key that writes in a folder: the folder id, the key's id, and the key. */
export type Writer = { folder: string; id: string; key: Pick<AccessKey, 'private'> }

// Paths: 1 to 4 segments of [a-z0-9][a-z0-9._-]{0,63}, at most 256 bytes. `profile` is a single path.
const SEGMENT = '[a-z0-9][a-z0-9._-]{0,63}'
export const PATH = new RegExp(`^${SEGMENT}(/${SEGMENT}){0,3}$`)
export const MAX_PATH = 256
/** An access key's id: 16 bytes, as 32 lower-case hex characters. */
export const KEY_ID = /^[0-9a-f]{32}$/

export function checkPath(path: unknown): asserts path is string {
  if (typeof path !== 'string' || path.length > MAX_PATH || !PATH.test(path)) fail('path', 'a path is 1 to 4 segments of [a-z0-9][a-z0-9._-]')
  if (path.split('/')[0] === PROFILE_PATH && path !== PROFILE_PATH) fail('path', 'profile is a single path')
}

/** The folder id of a main key: its fingerprint in base58. */
export function folderIdOf(mainPublicKey: Uint8Array): string {
  return base58.encode(fingerprintOf(mainPublicKey))
}

const FIELDS = new Set(['v', 'folder', 'path', 'time', 'key', 'main', 'body', 'locked', 'files'])
const isObject = (v: unknown): v is { [key: string]: unknown } => v !== null && typeof v === 'object' && !Array.isArray(v)

/** Every rule of an entry's text. Throws HostError. */
export function checkFields(value: unknown): asserts value is Fields {
  if (!isObject(value)) fail('shape', 'an entry is an object')
  for (const key of Object.keys(value)) if (!FIELDS.has(key)) fail('shape', `unknown field ${key}`)
  if (value.v !== VERSION) fail('version', 'v must be 1')
  const folder = idBytesOf(value.folder)
  if (!folder) fail('shape', 'folder is a folder id: 32 bytes in base58')
  checkPath(value.path)
  if (!Number.isSafeInteger(value.time) || (value.time as number) < 0) fail('time', 'time is whole milliseconds since 1970')
  if (value.path === PROFILE_PATH) {
    if ('key' in value) fail('unlisted', 'no access key writes the profile entry')
    const main = bytesOf(value.main, MAIN_PUBLIC_KEY_LENGTH)
    if (!main) fail('key', "main is the main key's public key: 64 bytes in base64url")
    if (!fingerprintOf(main).every((b, i) => b === folder[i])) fail('key', "the main key's fingerprint is not the folder id")
    if ('locked' in value) fail('shape', 'the profile entry is never locked')
  } else {
    if ('main' in value) fail('key', 'the main key signs only the profile entry')
    if (typeof value.key !== 'string' || !KEY_ID.test(value.key)) fail('key', "key is an access key's id: 32 lower-case hex characters")
  }
  if ('body' in value) {
    if (!isObject(value.body)) fail('body', 'body is an object')
    try {
      checkValue(value.body, 1)
    } catch (err) {
      fail('body', (err as Error).message)
    }
  }
  if ('locked' in value) {
    if (!Number.isSafeInteger(value.locked) || (value.locked as number) < 1) fail('shape', 'locked is the count of a folder key: a whole number from 1')
    if ('body' in value) fail('shape', 'a locked entry carries its body locked')
  }
  if ('files' in value) {
    if (!('body' in value) && !('locked' in value)) fail('files', 'a delete names no files')
    checkFiles(value.files, 'locked' in value)
  }
  if (value.path === PROFILE_PATH && 'body' in value) checkProfileBody(value.body as Body, value.time as number)
}

/** What is signed: the text and the locked bytes, each with its length in front. */
export function signedBytes(text: Uint8Array, locked: Uint8Array): Uint8Array {
  return concat(u32(text.length), text, u32(locked.length), locked)
}

function entryOf(fields: Fields, text: string, locked: Uint8Array, signature: Uint8Array): Entry {
  const signed = signedBytes(utf8(text), locked)
  return { fields, text, locked, signature, signed, id: hex.encode(sha256(signed)), bytes: concat(signed, u32(signature.length), signature) }
}

/** Sign an entry's fields and locked bytes with `signWith`. Throws HostError on fields that break a rule. */
export function signEntry(fields: Fields, locked: Uint8Array, signWith: (signed: Uint8Array) => Uint8Array): Entry {
  checkFields(fields)
  if ((fields.locked !== undefined) !== locked.length > 0) fail('shape', 'a locked entry, and only one, carries locked bytes')
  const text = canonical(fields)
  return entryOf(fields, text, locked, signWith(signedBytes(utf8(text), locked)))
}

/** An entry at `path`, signed by an access key: a body, or null to delete. */
export function entry(writer: Writer, path: string, body: Body | null, time: number, files?: FileName[]): Entry {
  const fields: Fields = { v: VERSION, folder: writer.folder, path, time, key: writer.id, ...(body !== null && { body }), ...(files && { files }) }
  return signEntry(fields, new Uint8Array(0), (bytes) => sign(writer.key, bytes))
}

/** The profile entry, signed by the main key: a body, or null to delete the folder. */
export function profileEntry(main: Pick<MainKey, 'publicKey' | 'secretKey'>, body: Body | ProfileBody | null, time: number, files?: FileName[]): Entry {
  const fields: Fields = { v: VERSION, folder: folderIdOf(main.publicKey), path: PROFILE_PATH, time, main: b64u.encode(main.publicKey), ...(body !== null && { body: body as Body }), ...(files && { files }) }
  return signEntry(fields, new Uint8Array(0), (bytes) => signMain(main, bytes))
}

/** Whether an entry deletes its path: no body, plain or locked. */
export function isDelete(e: Entry): boolean {
  return e.fields.body === undefined && e.fields.locked === undefined
}

/** Newer: the later time, then the larger id. */
export function isNewer(a: Entry, b: Entry): boolean {
  if (a.fields.time !== b.fields.time) return a.fields.time > b.fields.time
  return a.id > b.id
}

/** Did the main key the profile entry names sign it? */
export function checkProfileSignature(e: Entry): boolean {
  const main = bytesOf(e.fields.main, MAIN_PUBLIC_KEY_LENGTH)
  return e.fields.path === PROFILE_PATH && main !== null && checkMain(main, e.signed, e.signature)
}

/** Did this signing key, the access key's the profile entry lists, sign the entry? */
export function checkSignedBy(e: Entry, signing: Uint8Array): boolean {
  return e.fields.path !== PROFILE_PATH && check(signing, e.signed, e.signature)
}

/**
 * The blocks of the entries back to back in `bytes`, as a request or a page carries them, each
 * entry's three. Throws HostError `shape` where a length runs past the end.
 */
export function splitEntries(bytes: Uint8Array): Uint8Array[] {
  const out: Uint8Array[] = []
  for (let at = 0; at < bytes.length; ) {
    const start = at
    for (let block = 0; block < 3; block++) {
      if (at + 4 > bytes.length) fail('shape', 'an entry is three blocks, each with its length in front')
      at += 4 + readU32(bytes, at)
      if (at > bytes.length) fail('shape', 'a block runs past the end')
    }
    out.push(bytes.subarray(start, at))
  }
  return out
}

/**
 * One entry read off the wire: exactly three blocks; the text UTF-8 and canonical, and every rule of
 * its fields; locked bytes when, and only when, the text says it is locked. Its signature is checked
 * where its key is known (checkProfileSignature, checkSignedBy, the view). Throws HostError.
 */
export function readEntry(bytes: Uint8Array): Entry {
  const blocks: Uint8Array[] = []
  let at = 0
  for (let block = 0; block < 3; block++) {
    if (at + 4 > bytes.length) fail('shape', 'an entry is three blocks, each with its length in front')
    const length = readU32(bytes, at)
    if (at + 4 + length > bytes.length) fail('shape', 'a block runs past the end')
    blocks.push(bytes.subarray(at + 4, at + 4 + length))
    at += 4 + length
  }
  if (at !== bytes.length) fail('shape', 'bytes after the signature')
  const [textBytes, locked, signature] = blocks as [Uint8Array, Uint8Array, Uint8Array]
  let text: string
  let value: Json
  try {
    text = fromUtf8(textBytes)
    value = parseCanonical(text)
  } catch (err) {
    return fail('canonical', (err as Error).message)
  }
  checkFields(value)
  if ((value.locked !== undefined) !== locked.length > 0) fail('shape', 'a locked entry, and only one, carries locked bytes')
  if (signature.length === 0) fail('signature', 'no signature')
  const e = entryOf(value, text, new Uint8Array(locked), new Uint8Array(signature))
  return e
}
