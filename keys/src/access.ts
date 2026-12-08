// Access keys: the keys a profile hands out. Each is one 32-byte secret, derived from the main
// key's secret and a random id, and two keys derived from that secret: a signing key (Ed25519) and
// an encryption key (X-Wing, which is ML-KEM-768 with X25519).

import { ed25519 } from '@noble/curves/ed25519.js'
import { ml_kem768_x25519 } from '@noble/post-quantum/hybrid.js'
import { TEXT, assertBytes, copy, hkdf } from './recipe.ts'

export const ACCESS_SECRET_LENGTH = 32
/** An Ed25519 public key. */
export const SIGNING_KEY_LENGTH = 32
/** An Ed25519 signature: R, then S. */
export const SIGNATURE_LENGTH = 64
/** An X-Wing public key: ML-KEM-768's encapsulation key, 1,184 bytes, then the X25519 key, 32. */
export const ENCRYPTION_KEY_LENGTH = 1216

export type AccessKey = {
  /** The access key itself, 32 bytes: what goes to whoever it is for. Its two keys come from it. */
  secret: Uint8Array
  /** Public, 32 bytes: checks its signatures. */
  signing: Uint8Array
  /** Public, 1,216 bytes: what others lock to. */
  encryption: Uint8Array
  /** The private keys, 32 bytes each, derived from `secret`. They stay in memory, with it. */
  private: { signing: Uint8Array; encryption: Uint8Array }
}

/** A new access key's id: 16 random bytes, as 32 lower-case hex characters. */
export function newAccessKeyId(): string {
  return Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) => b.toString(16).padStart(2, '0')).join('')
}

/** The access key a profile's main key secret gives for an id. The person's devices can make it again. */
export async function accessKey(mainSecret: Uint8Array, id: string): Promise<AccessKey> {
  assertBytes("the main key's secret", mainSecret, 32)
  if (typeof id !== 'string' || !/^[0-9a-f]{32}$/.test(id)) throw new Error("an access key's id is 32 lower-case hex characters")
  return accessKeyFrom(await hkdf(mainSecret, TEXT.access(id), ACCESS_SECRET_LENGTH))
}

/**
 * The access key from its secret: what its holder runs. Its `sign` bytes are RFC 8032's private
 * key, and its `encrypt` bytes are X-Wing's private key, the seed its key pair is made from. The key
 * holds its own copy of the secret, so what the caller later does with its bytes does not change it.
 */
export async function accessKeyFrom(secret: Uint8Array): Promise<AccessKey> {
  assertBytes("an access key's secret", secret, ACCESS_SECRET_LENGTH)
  const signing = await hkdf(secret, TEXT.sign, 32)
  const encryption = await hkdf(secret, TEXT.encrypt, 32)
  return {
    secret: copy(secret),
    signing: ed25519.getPublicKey(signing),
    encryption: ml_kem768_x25519.keygen(encryption).publicKey,
    private: { signing, encryption },
  }
}

/** A signature: Ed25519 (RFC 8032) on the bytes as they are, 64 bytes. The same bytes always get the same signature. */
export function sign(key: Pick<AccessKey, 'private'>, bytes: Uint8Array): Uint8Array {
  return ed25519.sign(bytes, key.private.signing)
}

/**
 * Did this signing key make this signature on these bytes? One rule, the same in every app, with A
 * the signing key and R and S the signature's two halves:
 * - A and R are points on the curve, each written canonically: y below p, and no negative zero;
 * - S is below L;
 * - A is not of small order;
 * - [8][S]B = [8]R + [8][k]A, with k as RFC 8032 computes it from R's and A's bytes.
 * noble runs exactly this with `zip215: false`. Anything else is false.
 */
export function check(signing: Uint8Array, bytes: Uint8Array, signature: Uint8Array): boolean {
  try {
    if (signing.length !== SIGNING_KEY_LENGTH || signature.length !== SIGNATURE_LENGTH) return false
    return ed25519.verify(signature, bytes, signing, { zip215: false })
  } catch {
    return false
  }
}
