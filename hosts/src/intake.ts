// The checks a host runs to take an entry in (README.md, Taking an entry in), steps 2 to 4, in that
// order and with those codes. They ask the host as it stands (Here): its clock, its origin, and what
// it holds, through lookups that answer at once, so a host checks and keeps in one synchronous step.
// They give the host's answer where they stop: a refusal, or `already here`.
//
// An entry comes already read (readEntry, step 1, what it throws answered with refusal). A host's
// own choice, sizes included, comes after these checks (step 5): only then does it know whether an
// entry is a profile entry for a folder it holds, which it takes when no larger than the one it
// holds.

import { bytesOf } from './bytes.ts'
import type { Result } from './client.ts'
import { type Entry, MAX_FUTURE_MS, PROFILE_PATH, checkProfileSignature, checkSignedBy, isNewer } from './entry.ts'
import { HostError } from './fail.ts'
import { checkUpdate, hostsOf, keysOf, startOf } from './profile.ts'

/** A host's answer to one entry or file, or a package's own unit: a Result without its place in the request. */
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
}

/**
 * What a read or a check threw, as a host answers it: the HostError's code and message, with the
 * entry's id when it has one. Anything else is a bug, not a refusal, and is thrown again.
 */
export function refusal(err: unknown, id?: string): Answer {
  if (!(err instanceof HostError)) throw err
  return { ...(id && { id }), ok: false, error: err.code, message: err.message }
}

/** Whether a host holds a folder: the profile entry it has for the folder names the host (README.md, The profile entry). */
export function holds(profile: Entry | undefined, origin: string): boolean {
  return profile !== undefined && hostsOf(profile.fields.body).includes(origin)
}

/** The refusal when the host does not hold the folder: `elsewhere`. */
export function elsewhere(profile: Entry | undefined, origin: string): Answer | undefined {
  if (holds(profile, origin)) return undefined
  return { ok: false, error: 'elsewhere', message: profile ? "the folder's profile entry here does not name this host" : 'no profile entry for this folder here' }
}

/**
 * Taking an entry in, steps 2 to 4, for an entry the host has read: the answer, or undefined when
 * it goes on to the host's own choice. An entry it holds already, by its id, is `already here`
 * before any signature is checked: the host checked the copy it holds.
 */
export function checkEntryIn(e: Entry, here: Here): Answer | undefined {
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
  const away = elsewhere(profile, here.origin)
  if (away) return { id: e.id, ...away }
  const body = profile!.fields.body
  const key = keysOf(body).find((k) => k.id === e.fields.key && k.rights.includes('write'))
  if (!key || key.end !== undefined) return refuse('unlisted', 'the profile entry here lists no such key with write, not ended')
  if (!checkSignedBy(e, bytesOf(key.signing)!)) return refuse('signature', 'the key it names did not sign it')
  if (e.fields.time < startOf(body)) return refuse('older', 'dated before the folder started again')
  const held = here.entryAt(folder, path)
  if (held && !isNewer(e, held)) return refuse('older', 'a newer version is already here')
  return undefined
}
