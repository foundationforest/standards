// Access keys: the keys a profile hands out. Each is one 32-byte secret, derived from the main
// key's secret and a random id, and three keys derived from that secret: a signing key (ML-DSA-87
// with ECDSA P-384, both required), a small signing key (ECDSA P-384 alone) and an encryption key
// (ML-KEM-1024 with P-384). The small key is its own: RFC 10073 allows no key of a composite to
// sign anything else.

import { p384 } from '@noble/curves/nist.js'
import { sha512 } from '@noble/hashes/sha2.js'
import { ml_kem1024_p384 } from '@noble/post-quantum/hybrid.js'
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js'
import { TEXT, assertBytes, concat, hkdf, toBytes, toNumber, utf8 } from './recipe.ts'

export const ACCESS_SECRET_LENGTH = 32
/** ML-DSA-87's public key, 2,592 bytes, then the P-384 point uncompressed, 97. */
export const SIGNING_KEY_LENGTH = 2689
/** A P-384 point, uncompressed: 04, x, y. */
export const SMALL_KEY_LENGTH = 97
/** ML-KEM-1024's encapsulation key, 1,568 bytes, then the P-384 point uncompressed, 97. */
export const ENCRYPTION_KEY_LENGTH = 1665
/** ML-DSA-87's signature; ECDSA's, in DER, follows it and varies by a few bytes. */
const ML_DSA_SIGNATURE_LENGTH = 4627
const ML_DSA_PUBLIC_KEY_LENGTH = 2592
export const SMALL_SIGNATURE_LENGTH = 96

// RFC 10073's two strings for id-MLDSA87-ECDSA-P384-SHA512. Their bytes are the RFC's.
const PREFIX = utf8('CompositeAlgorithmSignatures2025')
const LABEL = utf8('COMPSIG-MLDSA87-ECDSA-P384-SHA512')

const P384_ORDER = p384.Point.Fn.ORDER

export type AccessKey = {
  /** The access key itself, 32 bytes: what goes to whoever it is for. Its three keys come from it. */
  secret: Uint8Array
  /** Public, 2,689 bytes: checks its full signatures. */
  signing: Uint8Array
  /** Public, 97 bytes: checks its small signatures. */
  small: Uint8Array
  /** Public, 1,665 bytes: what others lock to. */
  encryption: Uint8Array
  /** The private keys, derived from `secret`. They stay in memory, with it. */
  private: { mlDsa: Uint8Array; ecdsa: Uint8Array; small: Uint8Array; encryption: Uint8Array }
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

/** The access key from its secret: what its holder runs. */
export async function accessKeyFrom(secret: Uint8Array): Promise<AccessKey> {
  assertBytes("an access key's secret", secret, ACCESS_SECRET_LENGTH)
  const sign = await hkdf(secret, TEXT.sign, 88)
  // The first 32 bytes are ML-DSA.KeyGen_internal's seed; the last 56 give the P-384 key.
  const mlDsa = ml_dsa87.keygen(sign.subarray(0, 32))
  const ecdsa = p384Key(sign.subarray(32))
  const small = p384Key(await hkdf(secret, TEXT.small, 56))
  const encryption = await hkdf(secret, TEXT.encrypt, 32)
  return {
    secret,
    signing: concat(mlDsa.publicKey, p384.getPublicKey(ecdsa, false)),
    small: p384.getPublicKey(small, false),
    encryption: ml_kem1024_p384.keygen(encryption).publicKey,
    private: { mlDsa: mlDsa.secretKey, ecdsa, small, encryption },
  }
}

// FIPS 186-5, A.2.1: 64 bits more than the order's 384, reduced mod the order less one, plus one.
function p384Key(bytes: Uint8Array): Uint8Array {
  assertBytes('the bytes of a P-384 key', bytes, 56)
  return toBytes((toNumber(bytes) % (P384_ORDER - 1n)) + 1n, 48)
}

// RFC 10073's message representative, for an empty context: Prefix, Label, len(ctx) = 0, SHA-512(M).
function representative(bytes: Uint8Array): Uint8Array {
  return concat(PREFIX, LABEL, new Uint8Array(1), sha512(bytes))
}

/**
 * A full signature: Composite ML-DSA, id-MLDSA87-ECDSA-P384-SHA512 (RFC 10073), with an empty
 * context and no added randomness. ML-DSA-87's 4,627 bytes, then ECDSA's in DER.
 */
export function sign(key: Pick<AccessKey, 'private'>, bytes: Uint8Array): Uint8Array {
  const m = representative(bytes)
  return concat(
    ml_dsa87.sign(m, key.private.mlDsa, { context: LABEL, extraEntropy: false }),
    p384.sign(m, key.private.ecdsa, { format: 'der', prehash: true, lowS: false }),
  )
}

/** Did this signing key make this full signature on these bytes? Both of its keys must have signed. */
export function check(signing: Uint8Array, bytes: Uint8Array, signature: Uint8Array): boolean {
  try {
    if (signing.length !== SIGNING_KEY_LENGTH || signature.length <= ML_DSA_SIGNATURE_LENGTH) return false
    const m = representative(bytes)
    const first = ml_dsa87.verify(signature.subarray(0, ML_DSA_SIGNATURE_LENGTH), m, signing.subarray(0, ML_DSA_PUBLIC_KEY_LENGTH), { context: LABEL })
    const second = p384.verify(signature.subarray(ML_DSA_SIGNATURE_LENGTH), m, signing.subarray(ML_DSA_PUBLIC_KEY_LENGTH), { format: 'der', prehash: true, lowS: false })
    return first && second
  } catch {
    return false
  }
}

/** A small signature: ECDSA on P-384 with SHA-384 over the bytes, 96 bytes, r then s. No added randomness. */
export function signSmall(key: Pick<AccessKey, 'private'>, bytes: Uint8Array): Uint8Array {
  return p384.sign(bytes, key.private.small, { format: 'compact', prehash: true, lowS: false })
}

/** Did this small key make this small signature on these bytes? */
export function checkSmall(small: Uint8Array, bytes: Uint8Array, signature: Uint8Array): boolean {
  try {
    if (small.length !== SMALL_KEY_LENGTH || signature.length !== SMALL_SIGNATURE_LENGTH) return false
    return p384.verify(signature, bytes, small, { format: 'compact', prehash: true, lowS: false })
  } catch {
    return false
  }
}
