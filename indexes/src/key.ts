// The index key (../README.md, The index key): the key an index signs its lists with. An ordinary
// signing key: Ed25519 (RFC 8032), signed as keys/'s `sign` signs, with noble's ed25519, and checked
// with keys/'s `check`, the one rule every app runs. It is defined here, as the verifier key is in
// verifiers/.
//
// Its secret is 32 bytes, RFC 8032's private key itself; how an index makes them is its own. The key
// is spelled as its 32 bytes in lowercase hex, 64 characters, so that it is one path segment of a
// folder's (`proof/reports/<key>`), where base64url's capitals are not allowed.

import { ed25519 } from '@noble/curves/ed25519.js'
import { hex } from '@scure/base'

/** An index key's secret is 32 bytes: RFC 8032's private key. */
export const INDEX_SECRET_LENGTH = 32

/** An index's key. The secret stays with the index; `key` is what it publishes. */
export type IndexKey = {
  /** The 32 secret bytes. */
  secret: Uint8Array
  /** The public key, 32 bytes. */
  publicKey: Uint8Array
  /** The public key as it is spelled everywhere: lowercase hex, 64 characters. */
  key: string
}

/** An index key, from its 32 secret bytes: random, or derived from the index's own secret. */
export function indexKey(secret: Uint8Array): IndexKey {
  if (!(secret instanceof Uint8Array) || secret.length !== INDEX_SECRET_LENGTH) throw new Error(`an index key's secret is ${INDEX_SECRET_LENGTH} bytes`)
  const own = secret.slice()
  const publicKey = ed25519.getPublicKey(own)
  return { secret: own, publicKey, key: hex.encode(publicKey) }
}

/** The 32 bytes a key's spelling names. Throws for anything but 64 lowercase hex characters. */
export function keyBytes(key: unknown): Uint8Array {
  if (typeof key !== 'string' || !/^[0-9a-f]{64}$/.test(key)) throw new Error('an index key is 32 bytes in lowercase hex')
  return hex.decode(key)
}

/** Sign bytes with an index key, as RFC 8032 signs: one signature for one key and one message. */
export const signWith = (index: Pick<IndexKey, 'secret'>, bytes: Uint8Array): Uint8Array => ed25519.sign(bytes, index.secret)
