// What the proof secret gives: each profile's id, and the person's number at each verifier. Both are
// Poseidon hashes, the hash proofs work out cheaply. The proof secret is the only secret a proof
// takes, so the seed stays out of every proof.

import { base58 } from '@scure/base'
import { poseidon2 } from 'poseidon-lite/poseidon2'
import { SEED_LENGTH, TEXT, assertBytes, hkdf, textHash, toBytes, toNumber } from './recipe.ts'

/** 31 bytes: read big-endian, a number below the proofs' field, so a proof takes it as it is. */
export const PROOF_SECRET_LENGTH = 31

/** The order of BN254's scalar field: every number a proof takes is below it, and so is a profile id. */
export const BN254_R = 21888242871839275222246405745257275088548364400416034343698204186575808495617n

/** The proof secret: HKDF of the seed with `forest/proof`, 31 bytes. */
export async function proofSecret(seed: Uint8Array): Promise<Uint8Array> {
  assertBytes('seed', seed, SEED_LENGTH)
  return hkdf(seed, TEXT.proof, PROOF_SECRET_LENGTH)
}

/** `Poseidon(proof secret, textHash(text))`, both read big-endian as numbers. */
function numberOf(secret: Uint8Array, text: string): bigint {
  assertBytes('proof secret', secret, PROOF_SECRET_LENGTH)
  return poseidon2([toNumber(secret), toNumber(textHash(text))])
}

/**
 * The profile id the seed gives for a label: `Poseidon(proof secret, textHash("forest/profile/" ‖
 * label))`, written as its 32 bytes, big-endian, in base58. The empty label gives one like any other.
 */
export async function profileId(seed: Uint8Array, label: string): Promise<string> {
  return base58.encode(toBytes(numberOf(await proofSecret(seed), TEXT.profile(label)), 32))
}

/**
 * A profile id's number, as a proof takes it. An id has one spelling: 32 bytes in base58 that
 * spell a number below BN254_R. Anything else throws.
 */
export function profileIdNumber(id: string): bigint {
  let bytes: Uint8Array | undefined
  try {
    bytes = typeof id === 'string' ? base58.decode(id) : undefined
  } catch {
    bytes = undefined
  }
  const value = bytes?.length === 32 && base58.encode(bytes) === id ? toNumber(bytes) : BN254_R
  if (value >= BN254_R) throw new Error('a profile id is 32 bytes in base58, a number below BN254_R')
  return value
}

/** The person's number at a verifier, from the name the verifier publishes as its own. */
export async function verifierNumber(seed: Uint8Array, name: string): Promise<bigint> {
  return numberOf(await proofSecret(seed), TEXT.verifier(name))
}
