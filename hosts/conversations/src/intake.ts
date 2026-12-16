// The checks a host runs to take a knock in, and to answer a list or remove request (README.md,
// Taking a knock in, Listing and removing knocks), in that order and with those codes. Like hosts'
// checkEntryIn, each asks the host as it stands (KnockHere) through lookups that answer at once, and
// gives the host's answer where it stops: a refusal, or `already here`. Each takes the bytes and
// gives back what it read: nothing about a knock's or a request's size depends on what it says, so
// a host's sizes come first, and its own choice after.

import { check } from '@foundationforest/keys'
import { type Answer, type Here, bytesOf, elsewhere, keysOf, knockOf, refusal } from '@foundationforest/hosts'
import { type Knock, type KnocksRequestFields, REQUEST_WINDOW_MS, readKnock, readKnocksRequest } from './knocks.ts'
import type { Signed } from './signed.ts'

/** The host as the knock checks ask it: its clock, its origin, its profile entries, and the knocks it holds and closed. */
export type KnockHere = Pick<Here, 'now' | 'origin' | 'profile'> & {
  /** Whether it holds a knock for this folder with this knock id. */
  holdsKnock(folder: string, knock: string): boolean
  /** Whether this knock id was removed for this folder here. */
  closed(folder: string, knock: string): boolean
}

/** Taking a knock in, steps 1 (but its size) to 5: the knock, for the host's own choice, or the answer. */
export function checkKnockIn(bytes: Uint8Array, here: Omit<KnockHere, 'now'>): Knock | Answer {
  let k: Knock
  try {
    k = readKnock(bytes)
  } catch (err) {
    return refusal(err)
  }
  const { to, knock: id, count } = k.fields
  const profile = here.profile(to)
  const away = elsewhere(profile, here.origin)
  if (away) return away
  const listed = knockOf(profile!.fields.body)
  if (listed?.key === undefined) return { ok: false, error: 'closed', message: 'the folder takes no knocks: its profile entry lists no knock key' }
  if (here.closed(to, id)) return { ok: false, error: 'closed', message: 'this knock id was removed here' }
  if (here.holdsKnock(to, id)) return { ok: true, message: 'already here' }
  if (count !== listed.count) return { ok: false, error: 'count', message: `the profile entry here lists knock key ${listed.count}` }
  return k
}

/** A list or remove request, by Listing and removing knocks, steps 1 to 5: the request, or why not. */
export function checkKnocksRequest(bytes: Uint8Array, request: 'list' | 'remove', here: Pick<KnockHere, 'now' | 'origin' | 'profile'>): (Signed & { value: KnocksRequestFields }) | Answer {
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
  const away = elsewhere(profile, here.origin)
  if (away) return away
  const key = keysOf(profile!.fields.body).find((k) => k.id === value.key && k.rights.includes('read-conversations'))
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
