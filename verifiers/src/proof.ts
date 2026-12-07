// What both proofs share: a Groth16 proof as the 256 bytes a folder or a message carries it in, and
// making one with snarkjs. The 256 bytes are spelled as keys/ spells its main key proof, with its
// conversion.

import { PROOF_LENGTH, proofBytes, proofFromBytes, type Artifacts, type SnarkjsProof } from '@foundationforest/keys'
import { base64urlnopad } from '@scure/base'
import { groth16 } from 'snarkjs'
import { decode } from './signature.ts'

/**
 * Prove, and check that the proof carries the public numbers asked for, so a change in the circuit
 * or the setup files shows up here, and not as a proof every reader refuses. The proof's 256 bytes,
 * in base64url without padding.
 */
export async function prove(input: Record<string, unknown>, want: bigint[], artifacts: Artifacts): Promise<string> {
  const { proof, publicSignals } = (await groth16.fullProve(input, artifacts.wasm, artifacts.zkey)) as { proof: SnarkjsProof; publicSignals: string[] }
  if (publicSignals.length !== want.length || publicSignals.some((s, i) => BigInt(s) !== want[i])) throw new Error('the proof carries other public numbers than the ones asked for')
  return base64urlnopad.encode(proofBytes(proof))
}

/** Does this proof, its 256 bytes in base64url, hold for these public numbers under this proof check key? */
export async function holds(key: unknown, publicNumbers: bigint[], proof: unknown): Promise<boolean> {
  const bytes = typeof proof === 'string' && /^[A-Za-z0-9_-]{342}$/.test(proof) ? decode(proof) : null
  if (!bytes) return false
  try {
    return await groth16.verify(key, publicNumbers.map(String), proofFromBytes(bytes))
  } catch {
    return false
  }
}

/** Is this a proof's 256 bytes in base64url, in their one spelling? */
export const isProof = (proof: unknown): boolean => typeof proof === 'string' && /^[A-Za-z0-9_-]{342}$/.test(proof) && decode(proof)?.length === PROOF_LENGTH
