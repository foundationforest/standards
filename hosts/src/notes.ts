// Notes, and the steps of a profile entry that need the main key's secret. A note is what a listed
// access key is handed in the profile entry: the folder keys and knock secrets it holds, with their
// counts, locked to that key's encryption key alone (keys' lock), so the main key signs it with the
// rest. Inside, canonical JSON:
//
//   { folderKeys?: [{ count, key }], knockKeys?: [{ count, secret }] }     each value 32 bytes in base64url
//
// Every folder key and knock secret comes from the main key's secret and a count (keys/README.md),
// so the seed can always make them again, and no lost note locks a person out. Anyone can hand out
// what they choose; the main way is giveNotes: a key with `read` holds every folder key up to the
// current count, so it opens old locked entries too, and one with `read-conversations` every knock
// secret. A key with neither has no note.
//
// Ending a key that held the current folder key, or knock secret, moves the folder on to the next
// (endKey), and a merge that ends one does the same (mergeProfiles). Old locked entries are not
// locked again: what a key could open, it keeps.

import { type AccessKey, KEY_LENGTH, KNOCK_SECRET_LENGTH, folderKey, knockKey, lock, open } from '@foundationforest/keys'
import { b64u, bytesOf, fromUtf8, utf8 } from './bytes.ts'
import { type Json, canonical, parseCanonical } from './canonical.ts'
import { type Body, type Entry, isNewer } from './entry.ts'
import { fail } from './fail.ts'
import { type ListedKey, type ListedKnock, type ProfileBody, type Right, folderKeyOf, keysOf, knockOf, startOf } from './profile.ts'

/** What a note holds, by count: folder keys, and knock secrets. */
export type NoteContents = { folderKeys: Map<number, Uint8Array>; knockKeys: Map<number, Uint8Array> }

const isObject = (v: unknown): v is { [key: string]: unknown } => v !== null && typeof v === 'object' && !Array.isArray(v)

/** An access key as a profile entry lists it: its id, its two public keys, and its rights. Its note comes from giveNotes. */
export function listKey(key: Pick<AccessKey, 'signing' | 'encryption'>, id: string, rights: Right[]): ListedKey {
  return { id, signing: b64u.encode(key.signing), encryption: b64u.encode(key.encryption), rights: [...rights] }
}

/** A note: the contents locked to one encryption key, in base64url. */
export async function makeNote(encryption: Uint8Array, contents: NoteContents): Promise<string> {
  const list = (m: Map<number, Uint8Array>, name: string) => [...m].sort(([a], [b]) => a - b).map(([count, value]) => ({ count, [name]: b64u.encode(value) }))
  const inside: { [key: string]: Json } = {}
  if (contents.folderKeys.size) inside.folderKeys = list(contents.folderKeys, 'key')
  if (contents.knockKeys.size) inside.knockKeys = list(contents.knockKeys, 'secret')
  return b64u.encode(await lock([encryption], utf8(canonical(inside))))
}

/** What a note holds, opened with the access key it is for. Throws HostError `locked` where it does not open, or holds anything else. */
export async function openNote(key: { private: { encryption: Uint8Array } }, note: string): Promise<NoteContents> {
  const bytes = bytesOf(note)
  if (!bytes) fail('locked', 'a note is bytes in base64url')
  let value: Json
  try {
    value = parseCanonical(fromUtf8(await open(key, bytes)))
  } catch {
    return fail('locked', 'this key does not open the note, or it is not canonical')
  }
  if (!isObject(value) || Object.keys(value).some((f) => f !== 'folderKeys' && f !== 'knockKeys')) fail('locked', 'a note is { folderKeys?, knockKeys? }')
  const read = (list: unknown, name: string, length: number): Map<number, Uint8Array> => {
    const out = new Map<number, Uint8Array>()
    if (list === undefined) return out
    if (!Array.isArray(list)) fail('locked', `${name}s is a list`)
    for (const item of list) {
      const value = isObject(item) && Object.keys(item).length === 2 && Number.isSafeInteger(item.count) && (item.count as number) >= 1 ? bytesOf(item[name], length) : null
      if (!value || out.has(item.count as number)) fail('locked', `each of a note's ${name}s is { count, ${name} }, once a count`)
      out.set(item.count as number, value)
    }
    return out
  }
  return { folderKeys: read(value.folderKeys, 'key', KEY_LENGTH), knockKeys: read(value.knockKeys, 'secret', KNOCK_SECRET_LENGTH) }
}

/**
 * The body with a new note for every listed key that has not ended: the folder keys from 1 to the
 * current count for a key with `read`, every knock secret for one with `read-conversations`, and
 * no note for a key with neither.
 */
export async function giveNotes(mainSecret: Uint8Array, written: Body | ProfileBody): Promise<Body> {
  const body = written as Body
  const folderKeys = new Map<number, Uint8Array>()
  for (let count = 1; count <= folderKeyOf(body); count++) folderKeys.set(count, await folderKey(mainSecret, count))
  const knockKeys = new Map<number, Uint8Array>()
  for (let count = 1; count <= (knockOf(body)?.count ?? 0); count++) knockKeys.set(count, (await knockKey(mainSecret, count)).secret)
  const keys: Json[] = []
  for (const item of Array.isArray(body.keys) ? body.keys : []) {
    if (!isObject(item) || 'end' in item || typeof item.encryption !== 'string') {
      keys.push(item)
      continue
    }
    const rights = Array.isArray(item.rights) ? item.rights : []
    const contents: NoteContents = { folderKeys: rights.includes('read') ? folderKeys : new Map(), knockKeys: rights.includes('read-conversations') ? knockKeys : new Map() }
    const { note: _, ...rest } = item
    keys.push(contents.folderKeys.size || contents.knockKeys.size ? { ...rest, note: await makeNote(bytesOf(item.encryption)!, contents) } : rest)
  }
  return { ...body, ...(Array.isArray(body.keys) && { keys }) }
}

/** A knock key as a profile entry lists it while the folder takes knocks: its count and its public encryption key. */
export async function listKnock(mainSecret: Uint8Array, count: number): Promise<ListedKnock> {
  return { count, key: b64u.encode((await knockKey(mainSecret, count)).encryption) }
}

/**
 * The next knock key's count, listed as the current one is: with its key while the folder takes
 * knocks, without one while it does not. A key that ended held the secret of the current count
 * either way, so a folder that takes knocks again later must not take them at that count.
 */
async function nextKnock(mainSecret: Uint8Array, knock: ListedKnock): Promise<Json> {
  return knock.key !== undefined ? listKnock(mainSecret, knock.count + 1) : { count: knock.count + 1 }
}

/**
 * The body with key `id` ended at `end`: its encryption key and note go. If it held the current
 * folder key (it had `read`), the folder moves on to the next one; if it held the current knock
 * secret (it had `read-conversations`), to the next knock key's count. Then every key still listed
 * gets its note again (giveNotes).
 */
export async function endKey(mainSecret: Uint8Array, written: Body | ProfileBody, id: string, end: number): Promise<Body> {
  const body = written as Body
  const keys = keysOf(body)
  const key = keys.find((k) => k.id === id)
  if (!key) throw new Error(`no key ${id} is listed`)
  if (key.end !== undefined) throw new Error(`key ${id} has ended already`)
  const out: Body = { ...body, keys: (body.keys as Json[]).map((k) => (isObject(k) && k.id === id ? ended(k as ListedKey, end) : k)) }
  if (key.rights.includes('read') && folderKeyOf(body)) out.folderKey = folderKeyOf(body) + 1
  const knock = knockOf(body)
  if (key.rights.includes('read-conversations') && knock) out.knock = await nextKnock(mainSecret, knock)
  return giveNotes(mainSecret, out)
}

function ended(key: ListedKey, end: number): Json {
  const { encryption: _e, note: _n, ...rest } = key
  return { ...rest, end } as Json
}

/**
 * Two profile entries made apart, merged into a body every host holding either takes (checkUpdate),
 * signed with a time later than both: every key either lists, with every right either gives it and
 * the earlier end; the later start; the higher folder key and knock counts; the rest from the
 * newer. A key the merge ends that held the merged current folder key, or knock secret, in either,
 * moves the folder on, as endKey does. Then every key still listed gets its note again. Two
 * entries that list one id with a different signing or encryption key cannot be merged: an id keeps
 * its keys (checkUpdate).
 */
export async function mergeProfiles(mainSecret: Uint8Array, a: Entry, b: Entry): Promise<Body> {
  const [newer, older] = isNewer(a, b) ? [a, b] : [b, a]
  const n = newer.fields.body
  const o = older.fields.body
  if (!n || !o) throw new Error('a delete is not merged: a later delete, or a profile entry that starts after it, follows it')
  const keys = new Map<string, ListedKey>()
  for (const item of [...(o.keys as ListedKey[] | undefined ?? []), ...(n.keys as ListedKey[] | undefined ?? [])]) {
    const had = keys.get(item.id)
    if (!had) {
      keys.set(item.id, { ...item, rights: [...item.rights] })
      continue
    }
    if (had.signing !== item.signing) throw new Error(`key ${item.id} has two different signing keys`)
    if (had.encryption !== undefined && item.encryption !== undefined && had.encryption !== item.encryption) throw new Error(`key ${item.id} has two different encryption keys`)
    const end = had.end === undefined ? item.end : item.end === undefined ? had.end : Math.min(had.end, item.end)
    const merged: ListedKey = { ...had, ...item, rights: [...new Set([...item.rights, ...had.rights])] }
    keys.set(item.id, end === undefined ? merged : (ended(merged, end) as ListedKey))
  }
  const out: Body = { ...n }
  if (keys.size) out.keys = [...keys.values()] as Json[]
  const start = Math.max(startOf(n), startOf(o))
  if (start) out.start = start
  const folder = Math.max(folderKeyOf(n), folderKeyOf(o))
  if (folder) out.folderKey = folder
  const [kn, ko] = [knockOf(n), knockOf(o)]
  const knock = !kn ? ko : !ko ? kn : ko.count > kn.count ? ko : kn
  if (knock) out.knock = knock as Json
  // A key the merge ends, live in an input whose current count is the merged one, was handed that
  // folder key or knock secret there: move on.
  const liveIn = (body: Body, id: string, right: Right) => keysOf(body).some((k) => k.id === id && k.end === undefined && k.rights.includes(right))
  const endedNow = [...keys.values()].filter((k) => k.end !== undefined)
  if (folder && endedNow.some((k) => [n, o].some((body) => folderKeyOf(body) === folder && liveIn(body, k.id, 'read')))) out.folderKey = folder + 1
  if (knock && endedNow.some((k) => [n, o].some((body) => knockOf(body)?.count === knock.count && liveIn(body, k.id, 'read-conversations')))) out.knock = await nextKnock(mainSecret, knock)
  return giveNotes(mainSecret, out)
}
