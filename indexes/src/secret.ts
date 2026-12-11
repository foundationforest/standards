// What both proofs take from the seed, worked out as verifiers/ works them out in its
// src/verification.ts, which does not export them: these are its lines, carried here.

import { mainKey, proofSecret, textHash } from '@foundationforest/keys'
import { base58 } from '@scure/base'

const toNumber = (bytes: Uint8Array): bigint => bytes.reduce((v, b) => (v << 8n) | BigInt(b), 0n)

/** The proof secret as the number a proof takes. */
export const secretNumber = async (seed: Uint8Array): Promise<bigint> => toNumber(await proofSecret(seed))

/** A text's hash as the number a proof takes: keys/'s textHash, read big-endian. */
export const hashNumber = (text: string): bigint => toNumber(textHash(text))

/** The folder id the seed gives for a label: its main key's public key in base58 (keys/). */
export const folderFor = async (seed: Uint8Array, label: string): Promise<string> => base58.encode((await mainKey(seed, label)).publicKey)
