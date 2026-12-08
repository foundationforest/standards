// Locked entries: an entry whose body only the folder's own keys open. Its text says which folder
// key locked it, `locked: <count>`, and names its files as locked files (files.ts); its locked
// bytes, beside the text, are lockWith(folder key, canonical text of { body, files? }), where
// `files` names the same files with their real types and keys. The access key's signature covers the
// text and the locked bytes, outside the lock, so a host checks it and a reader knows who wrote it
// before opening anything.
//
// Anyone sees that the entry exists, its path, its time, its size, and the size of its files. A
// reader opens it with the folder key of its count, from a note (notes.ts).

import { lockWith, newKey, openWith, sign } from '@foundationforest/keys'
import { sha256 } from '@noble/hashes/sha2.js'
import { b64u, bytesOf, fromUtf8, hex, utf8 } from './bytes.ts'
import { type Json, canonical, parseCanonical } from './canonical.ts'
import { type Body, type Entry, type Fields, type Writer, VERSION, signEntry } from './entry.ts'
import { fail } from './fail.ts'
import { type LockedFile, checkLockedFiles, isMediaType, lockedFileName } from './files.ts'

/** What a locked entry holds, opened. */
export type Opened = { body: Body; files?: LockedFile[] }

const isObject = (v: unknown): v is { [key: string]: unknown } => v !== null && typeof v === 'object' && !Array.isArray(v)

/** A locked entry at `path`, signed by an access key: the body, and any locked files, locked with the folder key of `count`. */
export async function lockedEntry(writer: Writer, path: string, body: Body, time: number, folder: { count: number; key: Uint8Array }, files?: LockedFile[]): Promise<Entry> {
  const inside: { [key: string]: Json } = { body }
  if (files) {
    checkLockedFiles(files)
    inside.files = files
  }
  const locked = await lockWith(folder.key, utf8(canonical(inside)))
  const fields: Fields = { v: VERSION, folder: writer.folder, path, time, key: writer.id, locked: folder.count, ...(files && { files: files.map(lockedFileName) }) }
  return signEntry(fields, locked, (bytes) => sign(writer.key, bytes))
}

/**
 * A locked entry opened with `folderKeys`, by count. Throws HostError `locked` where it is not
 * locked, no key of its count is given, the key does not open it, or what it holds is not a
 * canonical { body, files? } naming the same files the text names.
 */
export async function openEntry(e: Entry, folderKeys: Map<number, Uint8Array>): Promise<Opened> {
  const count = e.fields.locked
  if (count === undefined) fail('locked', 'not a locked entry')
  const key = folderKeys.get(count)
  if (!key) fail('locked', `no folder key ${count} to open it with`)
  let value: Json
  try {
    value = parseCanonical(fromUtf8(await openWith(key, e.locked)))
  } catch {
    return fail('locked', 'the folder key does not open it, or what it holds is not canonical')
  }
  if (!isObject(value) || !isObject(value.body) || Object.keys(value).some((f) => f !== 'body' && f !== 'files')) fail('locked', 'a locked entry holds { body, files? }')
  const outside = e.fields.files ?? []
  if ('files' in value) {
    try {
      checkLockedFiles(value.files)
    } catch {
      fail('locked', 'its files are { sha256, type, size, key }')
    }
    const inside = value.files
    if (inside.length !== outside.length || inside.some((f, i) => f.sha256 !== outside[i]!.sha256 || f.size !== outside[i]!.size)) fail('locked', 'its files are not the ones its text names')
    return { body: value.body as Body, files: inside }
  }
  if (outside.length) fail('locked', 'its files are not the ones its text names')
  return { body: value.body as Body }
}

/** A file locked for a locked entry: its bytes locked with a key made for it alone, and its name with that key. */
export async function lockFile(bytes: Uint8Array, type: string): Promise<{ file: LockedFile; bytes: Uint8Array }> {
  if (!isMediaType(type)) fail('files', 'type is type/subtype in lower case, at most 255 characters')
  const key = newKey()
  const locked = await lockWith(key, bytes)
  return { file: { sha256: hex.encode(sha256(locked)), type, size: locked.length, key: b64u.encode(key) }, bytes: locked }
}

/** A locked file's bytes, opened with its key, once its locked bytes are checked against its hash. Throws HostError `locked`. */
export async function openFile(file: LockedFile, locked: Uint8Array): Promise<Uint8Array> {
  if (hex.encode(sha256(locked)) !== file.sha256) fail('locked', 'these are not the bytes the file names')
  try {
    return await openWith(bytesOf(file.key, 32)!, locked)
  } catch {
    return fail('locked', 'its key does not open it')
  }
}
