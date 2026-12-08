// Locking. With a key: AES-256-GCM. To access keys: the content locked once with a fresh key, and
// that key locked to each access key's encryption key with HPKE in its base mode.

import { KEM_MLKEM768_X25519 } from '@panva/hpke-noble'
import { sha256 } from '@noble/hashes/sha2.js'
import { AEAD_AES_256_GCM, CipherSuite, KDF_HKDF_SHA512 } from 'hpke'
import { ENCRYPTION_KEY_LENGTH } from './access.ts'
import { assertBytes, concat, copy } from './recipe.ts'

export const KEY_LENGTH = 32
const NONCE_LENGTH = 12
const TAG_LENGTH = 16
const CHECK_LENGTH = 32
/** What X-Wing writes for one encryption key, its encapsulation: 1,088 bytes of ML-KEM-768, then 32 of X25519. */
export const ENCAPSULATION_LENGTH = 1120
/** What HPKE writes for one encryption key: its encapsulation, then the fresh key locked, 32 bytes and a tag. */
export const SLOT_LENGTH = ENCAPSULATION_LENGTH + KEY_LENGTH + TAG_LENGTH

// HPKE's suite by its registered numbers: KEM 0x647a (MLKEM768-X25519, which is X-Wing), KDF 0x0003
// (HKDF-SHA512), AEAD 0x0002 (AES-256-GCM). Base mode, with an empty info and no associated data.
const suite = new CipherSuite(KEM_MLKEM768_X25519, KDF_HKDF_SHA512, AEAD_AES_256_GCM)

/** A new 32-byte key, from Web Crypto's random source. */
export function newKey(): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(KEY_LENGTH))
}

const aes = (key: Uint8Array, use: 'encrypt' | 'decrypt') => crypto.subtle.importKey('raw', copy(key), 'AES-GCM', false, [use])

/** Lock bytes with a 32-byte key: a random 12-byte nonce, then the locked bytes and their tag. */
export async function lockWith(key: Uint8Array, bytes: Uint8Array): Promise<Uint8Array> {
  assertBytes('a key', key, KEY_LENGTH)
  const nonce = crypto.getRandomValues(new Uint8Array(NONCE_LENGTH))
  const locked = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce }, await aes(key, 'encrypt'), copy(bytes))
  return concat(nonce, new Uint8Array(locked))
}

/** The bytes back. A wrong key, or anything changed, throws. */
export async function openWith(key: Uint8Array, locked: Uint8Array): Promise<Uint8Array> {
  assertBytes('a key', key, KEY_LENGTH)
  if (!(locked instanceof Uint8Array) || locked.length < NONCE_LENGTH + TAG_LENGTH) throw new Error('not something locked with a key')
  try {
    const bytes = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: copy(locked.subarray(0, NONCE_LENGTH)) }, await aes(key, 'decrypt'), copy(locked.subarray(NONCE_LENGTH)))
    return new Uint8Array(bytes)
  } catch {
    throw new Error('this key does not open it')
  }
}

/**
 * Lock bytes to access keys, by their public encryption keys: how many (2 bytes, big-endian), one
 * slot of 1,168 bytes for each, the SHA-256 of the fresh key, then the bytes locked with that key.
 */
export async function lock(encryptionKeys: Uint8Array[], bytes: Uint8Array): Promise<Uint8Array> {
  if (!Array.isArray(encryptionKeys) || encryptionKeys.length < 1 || encryptionKeys.length > 0xffff) throw new Error('lock to between 1 and 65,535 encryption keys')
  const key = newKey()
  const slots: Uint8Array[] = []
  for (const encryptionKey of encryptionKeys) {
    assertBytes('an encryption key', encryptionKey, ENCRYPTION_KEY_LENGTH)
    const { encapsulatedSecret, ciphertext } = await suite.Seal(await suite.DeserializePublicKey(encryptionKey), key)
    slots.push(encapsulatedSecret, ciphertext)
  }
  return concat(Uint8Array.of(encryptionKeys.length >> 8, encryptionKeys.length & 0xff), ...slots, sha256(key), await lockWith(key, bytes))
}

/**
 * Open what was locked to this key: an access key, or a knock key, by its private encryption key.
 * Each slot is tried in turn; the fresh key a slot gives counts only if its SHA-256 is the one
 * written, so one locked thing opens to the same bytes for every key it was locked to. Not locked
 * to this key, or anything changed: throws.
 */
export async function open(key: { private: { encryption: Uint8Array } }, locked: Uint8Array): Promise<Uint8Array> {
  if (!(locked instanceof Uint8Array) || locked.length < 2) throw new Error('not something locked to access keys')
  const count = (locked[0]! << 8) | locked[1]!
  const body = 2 + count * SLOT_LENGTH
  if (count < 1 || locked.length < body + CHECK_LENGTH + NONCE_LENGTH + TAG_LENGTH) throw new Error('not something locked to access keys')
  const check = locked.subarray(body, body + CHECK_LENGTH)
  const mine = await suite.DeserializePrivateKey(key.private.encryption, false)
  for (let at = 2; at < body; at += SLOT_LENGTH) {
    let fresh: Uint8Array
    try {
      fresh = await suite.Open(mine, locked.subarray(at, at + ENCAPSULATION_LENGTH), locked.subarray(at + ENCAPSULATION_LENGTH, at + SLOT_LENGTH))
    } catch {
      continue // a slot for another key
    }
    if (fresh.length === KEY_LENGTH && sha256(fresh).every((b, i) => b === check[i])) return openWith(fresh, locked.subarray(body + CHECK_LENGTH))
  }
  throw new Error('not locked to this key')
}
