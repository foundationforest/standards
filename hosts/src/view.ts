// The view: what a folder says, from whatever entries a reader holds, at the reader's clock. A pure
// function of the set of entries: where they came from and in what order does not matter, so two
// readers holding the same entries agree. A host takes an entry by the same rules (README.md, Hosts).
//
// Rules:
//   1. Entries dated more than MAX_FUTURE_MS ahead of the reader's clock are held back.
//   2. The current profile entry is the newest at `profile` signed by the main key whose
//      fingerprint is the folder id.
//   3. Any other entry counts when an access key the current profile entry lists with `write`
//      signed it and, if the key ended, it is dated at or before the end.
//   4. At each path, the newest entry that counts is current.
//   5. Newest: the later time, then the larger id. An entry with no body is a delete, and stays
//      current at its path.
//   6. A delete at `profile` deletes the folder: nothing else counts.
//   7. Nothing dated before the current profile entry's `start` counts.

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

// A signature is checked once per entry object and key, however many views are made.
const mainChecked = new WeakMap<Entry, boolean>()
const accessChecked = new WeakMap<Entry, Map<string, boolean>>()

/** Whether the main key a profile entry names signed it, checked once per entry object. */
export function mainSigned(e: Entry): boolean {
  let ok = mainChecked.get(e)
  if (ok === undefined) mainChecked.set(e, (ok = checkProfileSignature(e)))
  return ok
}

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

export function viewFolder(folder: string, entries: Iterable<Entry>, now: number): View {
  const ignored = new Map<string, Ignored>()
  const byPath = new Map<string, Entry[]>()
  for (const e of entries) {
    if (e.fields.folder !== folder) continue
    if (e.fields.time > now + MAX_FUTURE_MS) {
      ignored.set(e.id, 'future')
      continue
    }
    const list = byPath.get(e.fields.path)
    if (list) {
      if (!list.some((x) => x.id === e.id)) list.push(e)
    } else byPath.set(e.fields.path, [e])
  }
  const current = new Map<string, Entry>()
  let profile: Entry | null = null
  for (const e of (byPath.get(PROFILE_PATH) ?? []).sort(newestFirst)) {
    if (profile) ignored.set(e.id, 'older')
    else if (mainSigned(e)) current.set(PROFILE_PATH, (profile = e))
    else ignored.set(e.id, 'signature')
  }
  byPath.delete(PROFILE_PATH)
  const body = profile?.fields.body
  const keys = keysOf(body)
  const writers = new Map(keys.filter((k) => k.rights.includes('write')).map((k) => [k.id, k]))
  const start = startOf(body)
  for (const [path, list] of byPath) {
    for (const e of list.sort(newestFirst)) {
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
      if (!key || (key.end !== undefined && e.fields.time > key.end)) ignored.set(e.id, 'unlisted')
      else if (!signedBy(e, key.signing)) ignored.set(e.id, 'signature')
      else current.set(path, e)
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
