// The view: what a folder says, from whatever entries a reader holds, at the reader's clock. A pure
// function of the set of entries: where they came from and in what order does not matter, so two
// readers holding the same entries agree. A host takes an entry by the same rules (README.md, Hosts).
//
// Rules:
//   1. Entries dated more than MAX_FUTURE_MS ahead of the reader's clock are held back.
//   2. The current profile entry is the newest at `profile` signed by the main key whose public
//      key is the folder id.
//   3. Any other entry counts when an access key the current profile entry lists with `write`
//      signed it and, if the key ended, it is dated at or before the end.
//   4. At each path, the newest entry that counts is current.
//   5. Newest: the later time, then the larger id. An entry with no body is a delete, and stays
//      current at its path.
//   6. A delete at `profile` deletes the folder: nothing else counts.
//   7. Nothing dated before the current profile entry's `start` counts.
//
// Copies of one entry, from several hosts, share its id but may not share its signature: the id
// covers the text and the locked bytes, not the signature. So each copy is kept, and an id counts
// when any copy of it checks: a copy that does not check never stands in for one that does. Whoever
// holds a key can sign the same bytes twice, so two copies can both check: the view then keeps the
// one whose signature's bytes sort first, whatever order they came in. Either is the same entry;
// the order only makes the view's bytes a function of the set too.

import { type Entry, MAX_FUTURE_MS, PROFILE_PATH, checkProfileSignature, checkSignedBy, isDelete, isNewer } from './entry.ts'
import { bytesOf } from './bytes.ts'
import { type ListedKey, hostsOf, keysOf, startOf } from './profile.ts'

/** Why an entry a reader holds does not count. */
export type Ignored = 'future' | 'signature' | 'deleted' | 'unlisted' | 'started' | 'older'

export type View = {
  folder: string
  /** The current profile entry; a delete when the folder is deleted; null when there is none. */
  profile: Entry | null
  /** The current entry at every path, the profile entry's among them. A delete stays current at its path. */
  current: Map<string, Entry>
  /** The hosts the current profile entry names; none when there is none, or it is a delete. */
  hosts: string[]
  /** The access keys the current profile entry lists that count, ended ones among them. */
  keys: ListedKey[]
  /** Entries held for this folder that do not count, by id, with why. */
  ignored: Map<string, Ignored>
}

// A signature is checked once per entry object and key, however many views are made (the main key's
// in checkProfileSignature).
const accessChecked = new WeakMap<Entry, Map<string, boolean>>()

function signedBy(e: Entry, signing: string): boolean {
  let checked = accessChecked.get(e)
  if (!checked) accessChecked.set(e, (checked = new Map()))
  let ok = checked.get(signing)
  if (ok === undefined) {
    const key = bytesOf(signing)
    checked.set(signing, (ok = key !== null && checkSignedBy(e, key)))
  }
  return ok
}

const newestFirst = (a: Entry, b: Entry) => (isNewer(a, b) ? -1 : isNewer(b, a) ? 1 : 0)

/** Copies of one entry in one order, whatever order they came in: by their signatures' bytes, the shorter first where one starts the other. */
function bySignature(a: Entry, b: Entry): number {
  const length = Math.min(a.signature.length, b.signature.length)
  for (let i = 0; i < length; i++) if (a.signature[i] !== b.signature[i]) return a.signature[i]! - b.signature[i]!
  return a.signature.length - b.signature.length
}

export function viewFolder(folder: string, entries: Iterable<Entry>, now: number): View {
  const ignored = new Map<string, Ignored>()
  // Every copy of each id, by path: copies differ, if at all, only in their signatures.
  const byPath = new Map<string, Map<string, Entry[]>>()
  for (const e of entries) {
    if (e.fields.folder !== folder) continue
    if (e.fields.time > now + MAX_FUTURE_MS) {
      ignored.set(e.id, 'future')
      continue
    }
    const ids = byPath.get(e.fields.path) ?? new Map<string, Entry[]>()
    byPath.set(e.fields.path, ids)
    const copies = ids.get(e.id) ?? []
    ids.set(e.id, copies)
    // Two copies with the same signature bytes: one is enough to check.
    if (!copies.some((c) => c === e || bySignature(c, e) === 0)) copies.push(e)
  }
  for (const ids of byPath.values()) for (const copies of ids.values()) copies.sort(bySignature)
  /** Each id at a path, newest first, with its copies. */
  const newest = (ids: Map<string, Entry[]> | undefined) => [...(ids?.values() ?? [])].sort((a, b) => newestFirst(a[0]!, b[0]!))
  const current = new Map<string, Entry>()
  let profile: Entry | null = null
  for (const copies of newest(byPath.get(PROFILE_PATH))) {
    const id = copies[0]!.id
    if (profile) ignored.set(id, 'older')
    else {
      const checked = copies.find((e) => checkProfileSignature(e))
      if (checked) current.set(PROFILE_PATH, (profile = checked))
      else ignored.set(id, 'signature')
    }
  }
  byPath.delete(PROFILE_PATH)
  const body = profile?.fields.body
  const keys = keysOf(body)
  const writers = new Map(keys.filter((k) => k.rights.includes('write')).map((k) => [k.id, k]))
  const start = startOf(body)
  for (const [path, ids] of byPath) {
    for (const copies of newest(ids)) {
      const e = copies[0]!
      if (current.has(path)) {
        ignored.set(e.id, 'older')
        continue
      }
      if (!profile || isDelete(profile)) {
        ignored.set(e.id, profile ? 'deleted' : 'unlisted')
        continue
      }
      if (e.fields.time < start) {
        ignored.set(e.id, 'started')
        continue
      }
      const key = writers.get(e.fields.key ?? '')
      if (!key || (key.end !== undefined && e.fields.time > key.end)) {
        ignored.set(e.id, 'unlisted')
        continue
      }
      const checked = copies.find((c) => signedBy(c, key.signing))
      if (checked) current.set(path, checked)
      else ignored.set(e.id, 'signature')
    }
  }
  return { folder, profile, current, hosts: hostsOf(body), keys, ignored }
}

/** The live content of a view: current entries that are not deletes. */
export function liveContent(view: View): Map<string, Entry> {
  const out = new Map<string, Entry>()
  for (const [path, e] of view.current) if (!isDelete(e)) out.set(path, e)
  return out
}
