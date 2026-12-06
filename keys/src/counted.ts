// Two keys a main key's secret gives by a count, 1, 2, 3 and so on: knock keys and folder keys.
// Both come from the main key's secret, so the person's devices can always make them again, and two
// devices that move to the same count get the same key: no lost note locks a person out of their
// own folder.

import { ml_kem1024_p384 } from '@noble/post-quantum/hybrid.js'
import { KEY_LENGTH } from './lock.ts'
import { TEXT, assertBytes, hkdf } from './recipe.ts'

export const KNOCK_SECRET_LENGTH = 32

/** A knock key: a public encryption key whose 32-byte secret is what is handed out. */
export type KnockKey = {
  /** The knock key's secret, 32 bytes: the seed of its encryption key, and what is handed out. */
  secret: Uint8Array
  /** Public, 1,665 bytes: what others lock to. */
  encryption: Uint8Array
  /** The private key, which is the secret itself. */
  private: { encryption: Uint8Array }
}

/** A count: a whole number from 1, written in decimal with no leading zeros. */
function assertCount(count: unknown): asserts count is number {
  if (!Number.isSafeInteger(count) || (count as number) < 1) throw new Error('a count is a whole number from 1')
}

/** The knock key a main key's secret gives for a count. */
export async function knockKey(mainSecret: Uint8Array, count: number): Promise<KnockKey> {
  assertBytes("the main key's secret", mainSecret, 32)
  assertCount(count)
  return knockKeyFrom(await hkdf(mainSecret, TEXT.knock(count), KNOCK_SECRET_LENGTH))
}

/**
 * The knock key from its secret: what whoever is handed it runs. The secret is the seed of an
 * MLKEM1024-P384 key itself, made as an access key's encryption key is made from its `encrypt` bytes.
 */
export async function knockKeyFrom(secret: Uint8Array): Promise<KnockKey> {
  assertBytes("a knock key's secret", secret, KNOCK_SECRET_LENGTH)
  return { secret, encryption: ml_kem1024_p384.keygen(secret).publicKey, private: { encryption: secret } }
}

/** The folder key a main key's secret gives for a count: a key to lock and open with (lockWith, openWith). */
export async function folderKey(mainSecret: Uint8Array, count: number): Promise<Uint8Array> {
  assertBytes("the main key's secret", mainSecret, 32)
  assertCount(count)
  return hkdf(mainSecret, TEXT.folder(count), KEY_LENGTH)
}
