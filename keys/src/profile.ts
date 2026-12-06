// What the proof secret gives: each profile's id and proof number, and the person's number at each
// verifier. The proof secret is the only secret a proof takes, so the seed stays out of every proof.

import { sha256 } from '@noble/hashes/sha2.js'
import { base58 } from '@scure/base'
import { poseidon2 } from 'poseidon-lite/poseidon2'
import { SEED_LENGTH, TEXT, assertBytes, concat, hkdf, textHash, toNumber } from './recipe.ts'

/** 31 bytes: read big-endian, a number below the proofs' field, so a proof takes it as it is. */
export const PROOF_SECRET_LENGTH = 31

/** A profile id is 32 bytes, a SHA-256. */
export const PROFILE_ID_LENGTH = 32

/** The proof secret: HKDF of the seed with `forest/proof`, 31 bytes. */
export async function proofSecret(seed: Uint8Array): Promise<Uint8Array> {
  assertBytes('seed', seed, SEED_LENGTH)
  return hkdf(seed, TEXT.proof, PROOF_SECRET_LENGTH)
}

/** A profile id's 32 bytes: SHA-256(proof secret ‖ textHash("forest/profile/" ‖ label)), 55 bytes hashed. */
export function profileIdBytesOf(secret: Uint8Array, label: string): Uint8Array {
  assertBytes('proof secret', secret, PROOF_SECRET_LENGTH)
  return sha256(concat(secret, textHash(TEXT.profile(label))))
}

/** `Poseidon(proof secret, textHash(text))`, both read big-endian as numbers. */
export function numberOf(secret: Uint8Array, text: string): bigint {
  assertBytes('proof secret', secret, PROOF_SECRET_LENGTH)
  return poseidon2([toNumber(secret), toNumber(textHash(text))])
}

/** The profile id the seed gives for a label, in base58. The empty label gives one like any other. */
export async function profileId(seed: Uint8Array, label: string): Promise<string> {
  return base58.encode(profileIdBytesOf(await proofSecret(seed), label))
}

/** The profile's proof number: the same profile, in the form proofs work out cheaply. */
export async function proofNumber(seed: Uint8Array, label: string): Promise<bigint> {
  return numberOf(await proofSecret(seed), TEXT.profile(label))
}

/** The person's number at a verifier, from the name the verifier publishes as its own. */
export async function verifierNumber(seed: Uint8Array, name: string): Promise<bigint> {
  return numberOf(await proofSecret(seed), TEXT.verifier(name))
}

/** A profile id's 32 bytes from its base58. Anything else throws: an id has one spelling. */
export function profileIdBytes(id: string): Uint8Array {
  const bytes = typeof id === 'string' ? base58.decode(id) : undefined
  if (bytes?.length !== PROFILE_ID_LENGTH) throw new Error('a profile id is 32 bytes in base58')
  return bytes
}
