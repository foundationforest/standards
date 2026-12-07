// Site keys: one key the seed gives for each site, a site being an origin. No profile lists it.
// It is made from its secret as an access key is, and named by the SHA-256 of its signing key. What
// a site keeps under that id, and what a signature by it allows, are the site's.

import { sha256 } from '@noble/hashes/sha2.js'
import { base58 } from '@scure/base'
import { ACCESS_SECRET_LENGTH, SIGNING_KEY_LENGTH, accessKeyFrom, type AccessKey } from './access.ts'
import { SEED_LENGTH, TEXT, assertBytes, hkdf } from './recipe.ts'

/** A site key: an access key's three keys, and its id. */
export type SiteKey = AccessKey & {
  /** The SHA-256 of its signing key, in base58: what the site knows it by. */
  id: string
}

/**
 * The key the seed gives for a site. The origin is taken only as the HTML Standard serializes it,
 * which is what `URL.origin` gives (scheme, lower-case host, a port only when not the default, no
 * path), so one site never gets two keys.
 */
export async function siteKey(seed: Uint8Array, origin: string): Promise<SiteKey> {
  assertBytes('seed', seed, SEED_LENGTH)
  if (!isOrigin(origin)) throw new Error('a site is an origin, as URL.origin spells it')
  const key = await accessKeyFrom(await hkdf(seed, TEXT.site(origin), ACCESS_SECRET_LENGTH))
  return { ...key, id: siteKeyIdOf(key.signing) }
}

/** A site key's id from its signing key: the SHA-256 of its 2,689 bytes, in base58. */
export function siteKeyIdOf(signing: Uint8Array): string {
  assertBytes('a signing key', signing, SIGNING_KEY_LENGTH)
  return base58.encode(sha256(signing))
}

function isOrigin(value: unknown): value is string {
  try {
    return typeof value === 'string' && new URL(value).origin === value
  } catch {
    return false
  }
}
