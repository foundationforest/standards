// The profile entry's body: what a folder says about itself, and the one body every host reads. Its
// fields, the standard's (README.md, The profile entry):
//
//   { hosts, label?, profileId?, knock?, folderKey?, start?, keys? }
//
// `hosts` says where the folder lives. `label` and `profileId` are for markets: the profile the
// folder is (its proof is the entry at `proof/main-key`, proofs.ts). `knock` is the folder's knock
// key: its count, and its public encryption key while it takes knocks. `folderKey` is the count of the folder
// key locked entries are locked with now. `start` is when the folder started again: nothing dated
// before it counts. `keys` lists the access keys, each with its three public keys, its rights, its
// end once it ended, and its note. A market adds its own fields beside these.
//
// Updates only go one way (checkUpdate), so two profile entries made apart always merge into one
// every host takes (notes.ts).

import { ENCRYPTION_KEY_LENGTH, SIGNING_KEY_LENGTH, SMALL_KEY_LENGTH } from '@foundationforest/keys'
import { bytesOf, idBytesOf } from './bytes.ts'
import type { Body, Entry } from './entry.ts'
import { fail } from './fail.ts'

/** A profile entry names 1 to MAX_HOSTS hosts. */
export const MAX_HOSTS = 8
/** What a listed access key may do, said in public: these four. A right this code does not know grants nothing. */
export const RIGHTS = ['read', 'write', 'read-conversations', 'write-conversations'] as const
export type Right = (typeof RIGHTS)[number]

/**
 * An access key as a profile entry lists it: its id; its public signing, small and encryption keys
 * in base64url; its note, locked to its encryption key alone; its rights; and `end`, whole ms since
 * 1970, once it ended. An ended key keeps its signing and small keys; its encryption key and note
 * may go.
 */
export type ListedKey = { id: string; signing: string; small: string; encryption?: string; note?: string; rights: string[]; end?: number }
/** The knock key: its count, and its public encryption key while the folder takes knocks. */
export type ListedKnock = { count: number; key?: string }
/** A profile entry's body as an app writes it: the standard's fields, and a market's beside them. */
export type ProfileBody = { hosts: string[]; label?: string; profileId?: string; knock?: ListedKnock; folderKey?: number; start?: number; keys?: ListedKey[]; [field: string]: unknown }

const KEY_ID = /^[0-9a-f]{32}$/
const KEY_FIELDS = new Set(['id', 'signing', 'small', 'encryption', 'note', 'rights', 'end'])
const KNOCK_FIELDS = new Set(['count', 'key'])
const isObject = (v: unknown): v is { [key: string]: unknown } => v !== null && typeof v === 'object' && !Array.isArray(v)
const isCount = (v: unknown): v is number => Number.isSafeInteger(v) && (v as number) >= 1
const isTime = (v: unknown): v is number => Number.isSafeInteger(v) && (v as number) >= 0

/** Whether a URL is https, or http on loopback, for tests: what a host's origin is, and every hop of a file read. */
export function isHttpsOrLoopback(u: URL): boolean {
  const loopback = u.hostname === '127.0.0.1' || u.hostname === 'localhost' || u.hostname === '[::1]'
  return u.protocol === 'https:' || (u.protocol === 'http:' && loopback)
}

/** The origin form hosts are named by, or null. https only, except http on loopback for tests. */
export function normalizeOrigin(url: string): string | null {
  let u: URL
  try {
    u = new URL(url)
  } catch {
    return null
  }
  if (!isHttpsOrLoopback(u)) return null
  if (u.username || u.password || u.search || u.hash || (u.pathname !== '/' && u.pathname !== '')) return null
  return u.origin
}

/**
 * Every rule of a profile entry's body a host checks, for an entry dated `time`. Throws HostError
 * `profile`. The rest of the body is a reader's, and a market's.
 */
export function checkProfileBody(body: Body, time: number): void {
  const hosts = body.hosts
  if (!Array.isArray(hosts) || hosts.length < 1 || hosts.length > MAX_HOSTS) fail('profile', `hosts is 1 to ${MAX_HOSTS} origins`)
  for (const url of hosts) if (typeof url !== 'string' || normalizeOrigin(url) !== url) fail('profile', 'each host is an origin, https (http only on loopback)')
  if (new Set(hosts).size !== hosts.length) fail('profile', 'hosts repeat')
  if ('label' in body && typeof body.label !== 'string') fail('profile', 'label is text')
  if ('profileId' in body && !idBytesOf(body.profileId)) fail('profile', 'profileId is a profile id: 32 bytes in base58')
  if ('knock' in body) {
    const knock = body.knock
    if (!isObject(knock) || Object.keys(knock).some((f) => !KNOCK_FIELDS.has(f)) || !isCount(knock.count)) fail('profile', 'knock is { count, key? }, the count a whole number from 1')
    if ('key' in knock && !bytesOf(knock.key, ENCRYPTION_KEY_LENGTH)) fail('profile', "knock's key is a knock key's public encryption key, 1,665 bytes in base64url")
  }
  if ('folderKey' in body && !isCount(body.folderKey)) fail('profile', "folderKey is a folder key's count: a whole number from 1")
  if ('start' in body && (!isTime(body.start) || body.start > time)) fail('profile', "start is whole milliseconds since 1970, no later than the entry's time")
  if (!('keys' in body)) return
  if (!Array.isArray(body.keys)) fail('profile', 'keys is a list')
  const seen = new Set<string>()
  for (const item of body.keys) {
    if (!isObject(item)) fail('profile', 'a listed key is an object')
    if (typeof item.id !== 'string' || !KEY_ID.test(item.id)) fail('profile', "a listed key's id is 32 lower-case hex characters")
    if (seen.has(item.id)) fail('profile', 'a key is listed once')
    seen.add(item.id)
    if (!bytesOf(item.signing, SIGNING_KEY_LENGTH)) fail('profile', 'signing is a public signing key, 2,689 bytes in base64url')
    if (!bytesOf(item.small, SMALL_KEY_LENGTH)) fail('profile', 'small is a public small key, 97 bytes in base64url')
    if ('encryption' in item && !bytesOf(item.encryption, ENCRYPTION_KEY_LENGTH)) fail('profile', 'encryption is a public encryption key, 1,665 bytes in base64url')
    if ('note' in item && (typeof item.note !== 'string' || !bytesOf(item.note))) fail('profile', 'a note is bytes in base64url')
    if (!Array.isArray(item.rights) || item.rights.some((r) => typeof r !== 'string')) fail('profile', 'rights is a list of text')
    if ('end' in item && (!isTime(item.end) || item.end > time)) fail('profile', "end is whole milliseconds since 1970, no later than the entry's time")
    if (!('end' in item) && !('encryption' in item)) fail('profile', 'a key that has not ended gives its public encryption key')
  }
}

/** Every key a profile entry's body lists, as listed: the rules of an update compare these. */
function listed(body: Body): Map<string, { [key: string]: unknown }> {
  const items: unknown[] = Array.isArray(body.keys) ? body.keys : []
  return new Map(items.filter(isObject).map((k) => [k.id as string, k]))
}

/**
 * The access keys a profile entry's body lists that count, ended ones among them: each whose every
 * field this code knows. A key with a field it does not know counts for nothing: the field could
 * be a limit it would skip.
 */
export function keysOf(body: Body | undefined): ListedKey[] {
  return [...listed(body ?? {}).values()].filter((k): k is ListedKey => Object.keys(k).every((f) => KEY_FIELDS.has(f)))
}

/** The hosts a profile entry's body names; none when there is none, or it is a delete. */
export function hostsOf(body: Body | undefined): string[] {
  return Array.isArray(body?.hosts) ? body.hosts.filter((h): h is string => typeof h === 'string') : []
}

/** When the folder started again: the body's `start`, or 0. */
export function startOf(body: Body | undefined): number {
  return isTime(body?.start) ? body.start : 0
}

/** The count of the folder key the body says locked entries are locked with now, or 0 for none. */
export function folderKeyOf(body: Body | undefined): number {
  return isCount(body?.folderKey) ? body.folderKey : 0
}

/** The body's knock key, or null. */
export function knockOf(body: Body | undefined): ListedKnock | null {
  const knock = body?.knock
  return isObject(knock) && isCount(knock.count) ? (knock as ListedKnock) : null
}

/**
 * Whether `next` may follow `held` at `profile` on a host that holds `held`. Throws HostError
 * `backward` where it would go back:
 *
 * - every key `held` lists, `next` lists with the same signing and small keys, and every right it had;
 * - a key `held` ended, `next` ends no later;
 * - `start`, `folderKey` and the knock key's count are each the same or higher;
 * - after a delete, the next profile entry starts after the delete's time.
 *
 * A delete may follow anything. So two profile entries made apart always merge into one that may
 * follow both (notes.ts, mergeProfiles), and a host that missed an update takes the next.
 */
export function checkUpdate(held: Entry, next: Entry): void {
  const was = held.fields.body
  const now = next.fields.body
  if (now === undefined) return
  if (was === undefined) {
    if (startOf(now) <= held.fields.time) fail('backward', 'after a delete, a profile entry starts later than the delete')
    return
  }
  const keys = listed(now)
  for (const [id, old] of listed(was)) {
    const key = keys.get(id)
    if (!key) fail('backward', `key ${id} is no longer listed: end it instead`)
    if (key.signing !== old.signing || key.small !== old.small) fail('backward', `key ${id} changed its keys`)
    const rights = new Set(key.rights as string[])
    if ((old.rights as string[]).some((r) => !rights.has(r))) fail('backward', `key ${id} lost a right: rights are only added`)
    if ('end' in old && !((key.end as number | undefined) !== undefined && (key.end as number) <= (old.end as number))) fail('backward', `key ${id} ended: it stays ended, at the same time or earlier`)
  }
  if (startOf(now) < startOf(was)) fail('backward', 'start moved earlier')
  if (folderKeyOf(now) < folderKeyOf(was)) fail('backward', "the folder key's count went down")
  if ((knockOf(now)?.count ?? 0) < (knockOf(was)?.count ?? 0)) fail('backward', "the knock key's count went down")
}
