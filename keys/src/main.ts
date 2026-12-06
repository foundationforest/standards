// The main key: SLH-DSA-SHA2-256f (FIPS 205), one per profile, from the seed and the label. It
// signs one thing, the profile entry that lists the profile's access keys.

import { sha256 } from '@noble/hashes/sha2.js'
import { slh_dsa_sha2_256f } from '@noble/post-quantum/slh-dsa.js'
import { SEED_LENGTH, TEXT, assertBytes, hkdf } from './recipe.ts'

export const MAIN_PUBLIC_KEY_LENGTH = 64
export const MAIN_SIGNATURE_LENGTH = 49_856
export const FINGERPRINT_LENGTH = 32

export type MainKey = {
  /** The main key's secret, 32 bytes: the main key and every access key come from it. */
  secret: Uint8Array
  /** FIPS 205's private key, 128 bytes: SK.seed, SK.prf, PK.seed, PK.root. */
  secretKey: Uint8Array
  /** 64 bytes: PK.seed, PK.root. */
  publicKey: Uint8Array
  /** The SHA-256 of the public key: what the main key proof names. */
  fingerprint: Uint8Array
}

/** The main key the seed gives for a label. The empty label gives one like any other. */
export async function mainKey(seed: Uint8Array, label: string): Promise<MainKey> {
  assertBytes('seed', seed, SEED_LENGTH)
  const secret = await hkdf(seed, TEXT.main(label), 32)
  // 96 bytes, as slh_keygen_internal takes them: SK.seed, SK.prf, PK.seed.
  const { publicKey, secretKey } = slh_dsa_sha2_256f.keygen(await hkdf(secret, TEXT.mainKey, 96))
  return { secret, secretKey, publicKey, fingerprint: fingerprintOf(publicKey) }
}

/** A main key's fingerprint: the SHA-256 of its 64-byte public key. */
export function fingerprintOf(publicKey: Uint8Array): Uint8Array {
  assertBytes("a main key's public key", publicKey, MAIN_PUBLIC_KEY_LENGTH)
  return sha256(publicKey)
}

/**
 * The main key's signature on the bytes as they are: FIPS 205's slh_sign with an empty context and
 * no added randomness, so the same bytes always get the same 49,856 bytes.
 */
export function signMain(main: Pick<MainKey, 'secretKey'>, bytes: Uint8Array): Uint8Array {
  return slh_dsa_sha2_256f.sign(bytes, main.secretKey, { extraEntropy: false })
}

/** Did this main key sign these bytes? Anything that is not its signature on them is false. */
export function checkMain(publicKey: Uint8Array, bytes: Uint8Array, signature: Uint8Array): boolean {
  try {
    if (publicKey.length !== MAIN_PUBLIC_KEY_LENGTH || signature.length !== MAIN_SIGNATURE_LENGTH) return false
    return slh_dsa_sha2_256f.verify(signature, bytes, publicKey)
  } catch {
    return false
  }
}
