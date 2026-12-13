// What both proofs share: a Groth16 proof as the 256 bytes a folder or a message carries it in, and
// making one with snarkjs. snarkjs, about 570 KB, loads only inside the two functions that make or
// check a proof, so an app that only signs or checks a signature never loads it.

import { base64urlnopad } from '@scure/base'
import { decode } from './signature.ts'

/** snarkjs's Groth16, loaded the first time a proof is made or checked. */
const groth16 = async () => (await import('snarkjs')).groth16

/** BN254's base field: a proof's coordinates are below it. */
export const BN254_P = 21888242871839275222246405745257275088696311157297823662689037894645226208583n

export const PROOF_LENGTH = 256

/** A setup's proving files (proof/<name>/setup/): paths on Node, or the bytes in a browser. */
export type Artifacts = {
  wasm: string | Uint8Array
  zkey: string | Uint8Array
}

/** snarkjs writes points as decimal strings in projective form; the trailing 1 is dropped. */
export type SnarkjsProof = {
  pi_a: [string, string, string]
  pi_b: [[string, string], [string, string], [string, string]]
  pi_c: [string, string, string]
}

/**
 * Prove, and check that the proof carries the public numbers asked for, so a change in the circuit
 * or the setup files shows up here, and not as a proof every reader refuses. The proof's 256 bytes,
 * in base64url without padding.
 */
export async function prove(input: Record<string, unknown>, want: bigint[], artifacts: Artifacts): Promise<string> {
  const { proof, publicSignals } = (await (await groth16()).fullProve(input, artifacts.wasm, artifacts.zkey)) as { proof: SnarkjsProof; publicSignals: string[] }
  if (publicSignals.length !== want.length || publicSignals.some((s, i) => BigInt(s) !== want[i])) throw new Error('the proof carries other public numbers than the ones asked for')
  return base64urlnopad.encode(proofBytes(proof))
}

/** Does this proof, its 256 bytes in base64url, hold for these public numbers under this proof check key? */
export async function holds(key: unknown, publicNumbers: bigint[], proof: unknown): Promise<boolean> {
  const bytes = typeof proof === 'string' && /^[A-Za-z0-9_-]{342}$/.test(proof) ? decode(proof) : null
  if (!bytes) return false
  try {
    return await (await groth16()).verify(key, publicNumbers.map(String), proofFromBytes(bytes))
  } catch {
    return false
  }
}

/** Is this a proof's 256 bytes in base64url, in their one spelling? */
export const isProof = (proof: unknown): boolean => typeof proof === 'string' && /^[A-Za-z0-9_-]{342}$/.test(proof) && decode(proof)?.length === PROOF_LENGTH

/**
 * A proof's three points whole, 256 bytes: eight 32-byte big-endian numbers in the order Ethereum's
 * and Solana's BN254 precompiles read, each G2 pair's imaginary part first.
 */
export function proofBytes(proof: SnarkjsProof): Uint8Array {
  const { pi_a, pi_b, pi_c } = proof
  if (BigInt(pi_a[2]) !== 1n || BigInt(pi_c[2]) !== 1n || BigInt(pi_b[2][0]) !== 1n || BigInt(pi_b[2][1]) !== 0n) {
    throw new Error('a proof is three points as snarkjs writes them, each with its last coordinate 1')
  }
  const order = [pi_a[0], pi_a[1], pi_b[0][1], pi_b[0][0], pi_b[1][1], pi_b[1][0], pi_c[0], pi_c[1]]
  const out = new Uint8Array(PROOF_LENGTH)
  order.forEach((s, i) => {
    let n = coordinate(BigInt(s))
    for (let at = i * 32 + 31; at >= i * 32; at--, n >>= 8n) out[at] = Number(n & 0xffn)
  })
  return out
}

/** A proof from its 256 bytes, as snarkjs takes it; a coordinate at or above BN254's base field is refused. */
export function proofFromBytes(bytes: Uint8Array): SnarkjsProof {
  if (!(bytes instanceof Uint8Array) || bytes.length !== PROOF_LENGTH) throw new RangeError('a proof is 256 bytes')
  const n = Array.from({ length: 8 }, (_, i) => coordinate(bytes.subarray(i * 32, i * 32 + 32).reduce((v, b) => (v << 8n) | BigInt(b), 0n)).toString()) as [string, string, string, string, string, string, string, string]
  return { pi_a: [n[0], n[1], '1'], pi_b: [[n[3], n[2]], [n[5], n[4]], ['1', '0']], pi_c: [n[6], n[7], '1'] }
}

// snarkjs reads a coordinate modulo the field, so one with the modulus added would be the same
// point in other bytes. The precompiles refuse it, and so does this.
function coordinate(value: bigint): bigint {
  if (value >= BN254_P) throw new RangeError('a coordinate is below the base field modulus')
  return value
}
