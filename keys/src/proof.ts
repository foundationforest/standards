// The main key proof: "I know the proof secret behind this profile id, this is its proof number,
// and this is the main key I name for it." Groth16 on BN254; the circuit is proof/main-key.circom.

import { groth16 } from 'snarkjs'
import { base58 } from '@scure/base'
import { FINGERPRINT_LENGTH, fingerprintOf } from './main.ts'
import { PROFILE_ID_LENGTH, numberOf, profileIdBytes, profileIdBytesOf, proofSecret } from './profile.ts'
import { TEXT, TEXT_HASH_LENGTH, textHash, toBytes, toNumber } from './recipe.ts'
import { MAIN_KEY_VERIFICATION_KEY } from './verification-key.ts'

/** The order of BN254's scalar field: a proof's numbers are below it. */
export const BN254_R = 21888242871839275222246405745257275088548364400416034343698204186575808495617n
/** BN254's base field: a proof's coordinates are below it. */
export const BN254_P = 21888242871839275222246405745257275088696311157297823662689037894645226208583n

export const PROOF_LENGTH = 256

/** The setup's proving files (proof/setup/): paths on Node, or the bytes in a browser. */
export type Artifacts = {
  wasm: string | Uint8Array
  zkey: string | Uint8Array
}

/** What a profile shows of its main key. Everything here is public. */
export type MainKeyProof = {
  /** The profile id, in base58. */
  id: string
  /** The profile's proof number. */
  proofNumber: bigint
  /** The hash of the text `forest/profile/<label>`, 24 bytes. */
  textHash: Uint8Array
  /** The main key's fingerprint: the SHA-256 of its public key. */
  fingerprint: Uint8Array
  /** The proof, 256 bytes. */
  proof: Uint8Array
}

/** snarkjs writes points as decimal strings in projective form; the trailing 1 is dropped. */
export type SnarkjsProof = {
  pi_a: [string, string, string]
  pi_b: [[string, string], [string, string], [string, string]]
  pi_c: [string, string, string]
}

/**
 * The proof's public numbers, in the circuit's order: the id's first and last 16 bytes, the proof
 * number, the text's hash, the fingerprint's first and last 16 bytes. A 32-byte value does not fit
 * one number of the proof's field, so it goes in as two.
 */
function signals(id: Uint8Array, proofNumber: bigint, hash: Uint8Array, fingerprint: Uint8Array): bigint[] {
  return [toNumber(id.subarray(0, 16)), toNumber(id.subarray(16)), proofNumber, toNumber(hash), toNumber(fingerprint.subarray(0, 16)), toNumber(fingerprint.subarray(16))]
}

/** Make the main key proof for a label, on the device: it names `publicKey` as the profile's main key. */
export async function mainKeyProof(seed: Uint8Array, label: string, publicKey: Uint8Array, artifacts: Artifacts): Promise<MainKeyProof> {
  const secret = await proofSecret(seed)
  const text = TEXT.profile(label)
  const shown = { id: profileIdBytesOf(secret, label), proofNumber: numberOf(secret, text), textHash: textHash(text), fingerprint: fingerprintOf(publicKey) }
  const [idHigh, idLow, proofNumber, hash, fingerprintHigh, fingerprintLow] = signals(shown.id, shown.proofNumber, shown.textHash, shown.fingerprint)
  const input = { secret: toNumber(secret), idHigh, idLow, proofNumber, textHash: hash, fingerprintHigh, fingerprintLow }
  const { proof, publicSignals } = (await groth16.fullProve(input, artifacts.wasm, artifacts.zkey)) as { proof: SnarkjsProof; publicSignals: string[] }
  // Checked so a change in the circuit or the setup files shows up here, and not as a proof every
  // reader refuses.
  const want = [idHigh, idLow, proofNumber, hash, fingerprintHigh, fingerprintLow]
  if (publicSignals.length !== want.length || publicSignals.some((s, i) => BigInt(s) !== want[i])) throw new Error('the proof carries other public numbers than the ones asked for')
  return { ...shown, id: base58.encode(shown.id), proof: proofBytes(proof) }
}

/**
 * Does this main key proof hold: does whoever made it know the proof secret behind this id, is this
 * its proof number for this text, and is this fingerprint the main key it names? Checked with the
 * committed verification key. That the text is a label's, and the fingerprint a key's, is the
 * reader's to compare (`textHash`, `fingerprintOf`). Anything that is not a good proof is false.
 */
export async function checkMainKeyProof(shown: MainKeyProof): Promise<boolean> {
  try {
    const id = profileIdBytes(shown.id)
    if (typeof shown.proofNumber !== 'bigint' || shown.proofNumber < 0n || shown.proofNumber >= BN254_R) return false
    if (!(shown.textHash instanceof Uint8Array) || shown.textHash.length !== TEXT_HASH_LENGTH) return false
    if (!(shown.fingerprint instanceof Uint8Array) || shown.fingerprint.length !== FINGERPRINT_LENGTH || id.length !== PROFILE_ID_LENGTH) return false
    return await groth16.verify(MAIN_KEY_VERIFICATION_KEY, signals(id, shown.proofNumber, shown.textHash, shown.fingerprint).map(String), proofFromBytes(shown.proof))
  } catch {
    return false
  }
}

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
  order.forEach((s, i) => out.set(toBytes(coordinate(BigInt(s)), 32), i * 32))
  return out
}

/** A proof from its 256 bytes, as snarkjs takes it; a coordinate at or above BN254's base field is refused. */
export function proofFromBytes(bytes: Uint8Array): SnarkjsProof {
  if (!(bytes instanceof Uint8Array) || bytes.length !== PROOF_LENGTH) throw new RangeError('a proof is 256 bytes')
  const n = Array.from({ length: 8 }, (_, i) => coordinate(toNumber(bytes.subarray(i * 32, i * 32 + 32))).toString()) as [string, string, string, string, string, string, string, string]
  return { pi_a: [n[0], n[1], '1'], pi_b: [[n[3], n[2]], [n[5], n[4]], ['1', '0']], pi_c: [n[6], n[7], '1'] }
}

// snarkjs reads a coordinate modulo the field, so one with the modulus added would be the same
// point in other bytes. The precompiles refuse it, and so does this.
function coordinate(value: bigint): bigint {
  if (value >= BN254_P) throw new RangeError('a coordinate is below the base field modulus')
  return value
}
