// Files: bytes an entry names, such as a photo. Any entry but a delete MAY name them, beside its
// body, in its text:
//
//   files: [{ sha256, type, size }, …]
//
// and the folder's hosts keep the bytes, uploaded by their hash, while a current entry names them.
// Anyone fetches them by hash and checks it. They sit beside the body, not in it, so the body is
// wholly the writer's, and a host reads one place whether the entry is locked or not.
//
// A locked entry names locked files only: each the file's bytes locked with a key made for it
// alone (keys' newKey and lockWith), named outside by its own hash and size and the type
// application/octet-stream, so nothing outside says what it is. Inside, what the entry locks names
// the same files, each with its real type and its key (locked.ts).

import { sha256 } from '@noble/hashes/sha2.js'
import { hex } from './bytes.ts'
import { fail } from './fail.ts'

/** A file's name: what a stranger needs to fetch it from a folder's hosts and check it. */
export type FileName = {
  /** SHA-256 of the bytes, lowercase hex. */
  sha256: string
  /** The bytes' media type, type/subtype in lower case, such as image/jpeg. */
  type: string
  /** How many bytes. */
  size: number
}

/**
 * A locked file, as the locked entry that names it gives it inside: the locked bytes' hash and
 * size, as outside; the file's real type; and `key`, the 32-byte key that opens it, in base64url.
 */
export type LockedFile = FileName & { key: string }

const SHA256 = /^[0-9a-f]{64}$/
/** A media type, type/subtype in lower case, at most 255 characters: what a host serves back as content-type. */
export const MEDIA_TYPE = /^[a-z0-9][a-z0-9!#$&^_.+-]*\/[a-z0-9][a-z0-9!#$&^_.+-]*$/
/** The type every locked file is named by outside, whatever it is. */
export const LOCKED_FILE_TYPE = 'application/octet-stream'
/** A locked file's key: 32 bytes in base64url without padding, its one spelling. */
export const FILE_KEY = /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/
const FIELDS = ['sha256', 'type', 'size']
const LOCKED_FIELDS = ['sha256', 'type', 'size', 'key']
const isObject = (v: unknown): v is { [key: string]: unknown } => v !== null && typeof v === 'object' && !Array.isArray(v)

/** Whether text is a media type a file can carry. */
export function isMediaType(type: unknown): type is string {
  return typeof type === 'string' && type.length <= 255 && MEDIA_TYPE.test(type)
}

/** A file's name, from its bytes and their media type. */
export function fileOf(bytes: Uint8Array, type: string): FileName {
  const name = { sha256: hex.encode(sha256(bytes)), type, size: bytes.length }
  checkFiles([name])
  return name
}

/** One item's hash, type and size, the fields every file name has. */
function checkName(file: { [key: string]: unknown }): void {
  if (typeof file.sha256 !== 'string' || !SHA256.test(file.sha256)) fail('files', 'sha256 is 64 characters of lowercase hex')
  if (!isMediaType(file.type)) fail('files', 'type is type/subtype in lower case, at most 255 characters')
  if (!Number.isSafeInteger(file.size) || (file.size as number) < 0) fail('files', 'size is a whole number of bytes')
}

/**
 * An entry's `files`: a list of at least one file name, each exactly `{ sha256, type, size }`.
 * `locked`, for a locked entry: each names a locked file, its type LOCKED_FILE_TYPE. Throws
 * HostError with code `files`.
 */
export function checkFiles(value: unknown, locked = false): asserts value is FileName[] {
  if (!Array.isArray(value) || value.length === 0) fail('files', 'files is a list of at least one file')
  for (const file of value as unknown[]) {
    if (!isObject(file) || Object.keys(file).some((f) => !FIELDS.includes(f))) fail('files', 'a file is { sha256, type, size } and nothing else')
    checkName(file)
    if (locked && file.type !== LOCKED_FILE_TYPE) fail('files', `a locked entry, or an item, names locked files only, each of type ${LOCKED_FILE_TYPE}`)
  }
}

/**
 * The `files` inside a locked entry: a list of locked files, each exactly `{ sha256, type, size,
 * key }`. Throws HostError with code `files`.
 */
export function checkLockedFiles(value: unknown): asserts value is LockedFile[] {
  if (!Array.isArray(value) || value.length === 0) fail('files', 'files is a list of at least one file')
  for (const file of value as unknown[]) {
    if (!isObject(file) || Object.keys(file).some((f) => !LOCKED_FIELDS.includes(f))) fail('files', 'a locked file is { sha256, type, size, key } and nothing else')
    checkName(file)
    if (typeof file.key !== 'string' || !FILE_KEY.test(file.key)) fail('files', 'key is 32 bytes in base64url')
  }
}

/** A locked file's name outside: its hash and size, and LOCKED_FILE_TYPE; never its key or its real type. */
export function lockedFileName(file: LockedFile): FileName {
  return { sha256: file.sha256, type: LOCKED_FILE_TYPE, size: file.size }
}
