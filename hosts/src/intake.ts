// The checks a host runs to take a write in (README.md, Hosts): Taking an entry in, steps 1 to 3,
// Taking a knock in, steps 1 to 5, and Listing and removing knocks, in that order and with those
// codes. Each asks the host as it stands (Here): its clock, its origin, and what it holds, through
// lookups that answer at once, so a host checks and keeps in one synchronous step. Each gives the
// host's answer where it stops: a refusal, or `already here`.
//
// An entry comes already read (readEntry, what it throws answered with refusal): by step 4's MUST
// NOT, a host that limits sizes reads an entry before its size step, since only then does it know
// whether it is a profile entry for a folder it holds, no larger than the one it holds, which it
// takes whatever its size. A knock and a request come as bytes, and go back read: nothing about
// their size depends on what they say. A host's sizes come before these checks and its own choice
// after them: both are its own (What a host chooses). So is what it drops once it keeps.

import { check } from '@foundationforest/keys'
import { bytesOf } from './bytes.ts'
import type { Result } from './client.ts'
import { type Entry, MAX_FUTURE_MS, PROFILE_PATH, checkProfileSignature, checkSignedBy, isNewer } from './entry.ts'
import { HostError } from './fail.ts'
import { type Knock, type KnocksRequestFields, REQUEST_WINDOW_MS, readKnock, readKnocksRequest } from './knocks.ts'
import { checkUpdate, hostsOf, keysOf, knockOf, startOf } from './profile.ts'
import type { Signed } from './signed.ts'

/** A host's answer to one entry, file, item or knock: a Result without its place in the request. */
export type Answer = Omit<Result, 'i'>

/** The host as the checks ask it. Each check takes only what it asks. */
export type Here = {
  /** Its clock, in ms since 1970. */
  now: number
  /** Its own origin, as a profile entry names it. */
  origin: string
  /** The profile entry it holds for a folder, a delete at `profile` included. */
  profile(folder: string): Entry | undefined
  /** Whether it holds an entry with this id. */
  holdsEntry(id: string): boolean
  /** The entry it holds at a folder's path. */
  entryAt(folder: string, path: string): Entry | undefined
  /** Whether it holds a knock for this folder with this knock id. */
  holdsKnock(folder: string, knock: string): boolean
  /** Whether this knock id was removed for this folder here. */
  closed(folder: string, knock: string): boolean
}

/** What a read or a check threw, as a host answers it: a HostError's code, or `invalid`, and its message; with the entry's id when it has one. */
export const refusal = (err: unknown, id?: string): Answer => ({ ...(id && { id }), ok: false, error: err instanceof HostError ? err.code : 'invalid', message: (err as Error).message })

const elsewhere = (profile: Entry | undefined) => (profile ? "the folder's profile entry here does not name this host" : 'no profile entry for this folder here')

/** Taking an entry in, steps 1 (but the reading and the size) to 3, for an entry the host has read: the answer, or undefined when it goes on to the host's own choice. */
export function checkEntryIn(e: Entry, here: Pick<Here, 'now' | 'origin' | 'profile' | 'holdsEntry' | 'entryAt'>): Answer | undefined {
  const refuse = (error: string, message: string): Answer => ({ id: e.id, ok: false, error, message })
  if (e.fields.time > here.now + MAX_FUTURE_MS) return refuse('future', 'dated more than ten minutes ahead')
  if (here.holdsEntry(e.id)) return { id: e.id, ok: true, message: 'already here' }
  const { folder, path } = e.fields
  const profile = here.profile(folder)
  if (path === PROFILE_PATH) {
    if (!checkProfileSignature(e)) return refuse('signature', "the folder's main key did not sign it")
    if (profile) {
      if (!isNewer(e, profile)) return refuse('older', 'a newer profile entry is already here')
      try {
        checkUpdate(profile, e)
      } catch (err) {
        return refusal(err, e.id)
      }
    }
    return undefined
  }
  const body = profile?.fields.body
  if (!profile || !hostsOf(body).includes(here.origin)) return refuse('elsewhere', elsewhere(profile))
  const key = keysOf(body).find((k) => k.id === e.fields.key && k.rights.includes('write'))
  if (!key || key.end !== undefined) return refuse('unlisted', 'the profile entry here lists no such key with write, not ended')
  if (!checkSignedBy(e, bytesOf(key.signing)!)) return refuse('signature', 'the key it names did not sign it')
  if (e.fields.time < startOf(body)) return refuse('older', 'dated before the folder started again')
  const held = here.entryAt(folder, path)
  if (held && !isNewer(e, held)) return refuse('older', 'a newer version is already here')
  return undefined
}

/** Taking a knock in, steps 1 (but its size) to 5: the knock, for the host's own choice, or the answer. */
export function checkKnockIn(bytes: Uint8Array, here: Pick<Here, 'origin' | 'profile' | 'holdsKnock' | 'closed'>): Knock | Answer {
  let k: Knock
  try {
    k = readKnock(bytes)
  } catch (err) {
    return refusal(err)
  }
  const { to, knock: id, count } = k.fields
  const profile = here.profile(to)
  if (!profile || !hostsOf(profile.fields.body).includes(here.origin)) return { ok: false, error: 'elsewhere', message: elsewhere(profile) }
  const listed = knockOf(profile.fields.body)
  if (listed?.key === undefined) return { ok: false, error: 'closed', message: 'the folder takes no knocks: its profile entry lists no knock key' }
  if (here.closed(to, id)) return { ok: false, error: 'closed', message: 'this knock id was removed here' }
  if (here.holdsKnock(to, id)) return { ok: true, message: 'already here' }
  if (count !== listed.count) return { ok: false, error: 'count', message: `the profile entry here lists knock key ${listed.count}` }
  return k
}

/** A list or remove request, by Listing and removing knocks, steps 1 to 5: the request, or why not. */
export function checkKnocksRequest(bytes: Uint8Array, request: 'list' | 'remove', here: Pick<Here, 'now' | 'profile'>): (Signed & { value: KnocksRequestFields }) | Answer {
  let r: Signed & { value: KnocksRequestFields }
  try {
    r = readKnocksRequest(bytes)
  } catch (err) {
    return refusal(err)
  }
  const { value } = r
  if (value.request !== request) return { ok: false, error: 'shape', message: `this takes a ${request} request` }
  if (Math.abs(value.time - here.now) > REQUEST_WINDOW_MS) return { ok: false, error: 'time', message: 'dated more than ten minutes from this host’s clock' }
  const profile = here.profile(value.folder)
  if (!profile) return { ok: false, error: 'elsewhere', message: 'no profile entry for this folder here' }
  const key = keysOf(profile.fields.body).find((k) => k.id === value.key && k.rights.includes('read-conversations'))
  if (!key || key.end !== undefined) return { ok: false, error: 'unlisted', message: 'the profile entry here lists no such key with read-conversations, not ended' }
  let signed = false
  try {
    signed = check(bytesOf(key.signing)!, r.signed, r.signature)
  } catch {
    // Not a signature that key could check: refused below.
  }
  if (!signed) return { ok: false, error: 'signature', message: 'the key it names did not sign it' }
  return r
}
