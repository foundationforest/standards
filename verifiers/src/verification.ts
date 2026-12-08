// The verification proof (../README.md, The verification proof): "a verifier with this key signed,
// under this name, for the number my proof secret gives at that name, and this profile id is the
// one my proof secret gives for this label." Groth16 on BN254; the circuit is
// proof/verification/verification.circom.
//
// It is kept in the profile's folder at proof/verification/<key>, one entry per verifier key:
//   body: { name, version, proof }
// The entry does not carry the profile id: a reader takes it, and the label, from the folder's
// profile entry.

import { TEXT, profileId, profileIdNumber, proofSecret, verifierNumber } from '@foundationforest/keys'
import { checkNumber, pointOf } from './key.ts'
import { isObject, isText } from './list.ts'
import { type Artifacts, holds, isProof, prove } from './proof.ts'
import { type Read, type VerifierSignature, hashNumber, readFields, signedNumber } from './signature.ts'
import { VERIFICATION_PROOF_KEY } from './verification-key.ts'

/**
 * The name of the circuit and the setup this library proves and checks with: the setup recorded in
 * proof/verification/setup/setup.json. A new setup is a new name.
 */
export const VERIFICATION_VERSION = '1'

/** Where a profile's folder keeps its verification proofs: `proof/verification/<key>`. */
export const VERIFICATION_PATH = 'proof/verification'

/** A verification proof's entry body. */
export type VerificationBody = {
  /** The verifier's name, as it signed under it. */
  name: string
  /** The name of the circuit and setup it was made with. */
  version: string
  /** The proof's 256 bytes in base64url without padding (proof.ts). */
  proof: string
}

/** What a reader learns from a verification proof that holds: which key signed, under which name. */
export type Verified = { key: string; name: string }

/** A version the reader does not know: neither true nor false, and the app can say "update". */
export type UnknownVersion = { unknownVersion: string }

/** The proof secret as the number a proof takes. */
export const secretNumber = async (seed: Uint8Array): Promise<bigint> => (await proofSecret(seed)).reduce((v, b) => (v << 8n) | BigInt(b), 0n)

/**
 * What the verification proof's circuit takes, and the public numbers it gives, in the circuit's
 * order: the profile id's number, the label's hash, the key's x and y, the name hash. Nothing is
 * checked: `verificationProof` checks first; this is exported for tests that drive the circuit
 * themselves.
 */
export function verificationInput(secret: bigint, read: Read, label: string, number: bigint): { input: Record<string, bigint>; publicNumbers: bigint[] } {
  const labelHash = hashNumber(TEXT.profile(label))
  const publicNumbers = [number, labelHash, read.point[0], read.point[1], read.nameHash]
  // `proofNumber` is the circuit's own name for the profile id's number: a name baked into the
  // circuit, so it stays, or the circuit and its setup would change.
  const input = { proofNumber: number, labelHash, keyX: read.point[0], keyY: read.point[1], nameHash: read.nameHash, secret, facts: read.facts, R8x: read.signed.R8[0], R8y: read.signed.R8[1], S: read.signed.S }
  return { input, publicNumbers }
}

/**
 * Read a signature for a proof: refuses one for another proof secret or name, and one its key did
 * not sign, before proving anything.
 */
export async function signatureFor(seed: Uint8Array, signature: VerifierSignature): Promise<Read> {
  const read = readFields(signature, true)
  if (read.number !== (await verifierNumber(seed, read.json.name))) throw new Error('this signature is not for this proof secret at this name')
  if (!checkNumber(read.point, signedNumber(read.nameHash, read.number, read.facts), read.signed)) throw new Error('the verifier key did not sign this')
  return read
}

/**
 * Make the verification proof for one profile, on the device, from the seed and a verifier's
 * signature: the entry the profile's folder keeps it as.
 */
export async function verificationProof(input: { seed: Uint8Array; signature: VerifierSignature; label: string; artifacts: Artifacts }): Promise<{ path: string; body: VerificationBody }> {
  const read = await signatureFor(input.seed, input.signature)
  const { input: signals, publicNumbers } = verificationInput(await secretNumber(input.seed), read, input.label, profileIdNumber(await profileId(input.seed, input.label)))
  const proof = await prove(signals, publicNumbers, input.artifacts)
  return { path: `${VERIFICATION_PATH}/${read.json.key}`, body: { name: read.json.name, version: VERIFICATION_VERSION, proof } }
}

/**
 * Does this verification proof entry hold for the profile with this profile id and label: did the
 * key its path names sign, under the name its body says, for the number the same proof secret
 * gives at that name? The profile id and label are what the folder's profile entry states, never
 * the entry's. Gives the key and the name when it holds; `{ unknownVersion }` for a version this
 * library does not know; null for anything else.
 */
export async function checkVerificationProof(input: { path: string; body: unknown; profileId: string; label: string }): Promise<Verified | UnknownVersion | null> {
  try {
    const { path, body, label } = input
    if (typeof path !== 'string' || !path.startsWith(`${VERIFICATION_PATH}/`)) return null
    const key = path.slice(VERIFICATION_PATH.length + 1)
    const point = pointOf(key)
    if (!isObject(body) || typeof body.version !== 'string') return null
    if (body.version !== VERIFICATION_VERSION) return { unknownVersion: body.version }
    const { name, proof } = body
    if (!isText(name) || !isProof(proof) || !isText(label)) return null
    const shown = [profileIdNumber(input.profileId), hashNumber(TEXT.profile(label)), point[0], point[1], hashNumber(TEXT.verifier(name))]
    return (await holds(VERIFICATION_PROOF_KEY, shown, proof)) ? { key, name } : null
  } catch {
    return null
  }
}
