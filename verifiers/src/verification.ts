// The verification proof (../README.md, The verification proof): "a verifier with this key signed,
// under this name, for the number my proof secret gives at that name; this profile id is the one my
// proof secret gives for this label; and I made this for what made for holds." Groth16 on BN254; the
// circuit is proof/verification/verification.circom.
//
// Made for its folder, it is kept there at proof/verification/<key>, one entry per verifier key:
//   body: { name, profileId, version, proof }
// Made for one reader at one time, it travels as the facts proof does, the main way as a message's
// body:
//   { verificationProof: { key, name, profileId, version, time, to, proof } }
// Neither carries the folder or the label: a reader takes the folder from where it read the proof,
// and the label from that folder's profile entry.

import { TEXT, mainKey, profileId, profileIdNumber, proofSecret, verifierNumber } from '@foundationforest/keys'
import { base58 } from '@scure/base'
import { checkNumber, pointOf } from './key.ts'
import { isObject, isText } from './list.ts'
import { type Artifacts, holds, isProof, prove } from './proof.ts'
import { type Read, type VerifierSignature, hashNumber, readFields, signedNumber } from './signature.ts'
import { VERIFICATION_PROOF_KEY } from './verification-key.ts'

/**
 * The name of the circuit and the setup this library proves and checks with: the setup recorded in
 * proof/verification/setup/setup.json. A new setup is a new name.
 */
export const VERIFICATION_VERSION = '2'

/** Where a profile's folder keeps its verification proofs: `proof/verification/<key>`. */
export const VERIFICATION_PATH = 'proof/verification'

/** A verification proof's entry body, kept in the folder it was made for. */
export type VerificationBody = {
  /** The verifier's name, as it signed under it. */
  name: string
  /** The profile id it proves, in base58. */
  profileId: string
  /** The name of the circuit and setup it was made with. */
  version: string
  /** The proof's 256 bytes in base64url without padding (proof.ts). */
  proof: string
}

/** A verification proof made for one reader at one time, as it travels, the main way as a message's body. */
export type VerificationProofBody = {
  verificationProof: {
    /** The verifier key that signed. */
    key: string
    /** The verifier's name, as it signed under it. */
    name: string
    /** The profile id it proves, in base58. */
    profileId: string
    /** The name of the circuit and setup it was made with. */
    version: string
    /** When it was made, in whole milliseconds since 1970: the maker's word. */
    time: number
    /** Whom it was made for: any text the reader knows as itself. */
    to: string
    /** The proof's 256 bytes in base64url without padding. */
    proof: string
  }
}

/** What a reader learns from a verification proof that holds: which key signed, under which name, for which profile id. */
export type Verified = { key: string; name: string; profileId: string }

/** A version the reader does not know: neither true nor false, and the app can say "update". */
export type UnknownVersion = { unknownVersion: string }

/** Whom and when a proof that travels was made for. */
export type Reader = { time: number; to: string }

/** The proof secret as the number a proof takes. */
export const secretNumber = async (seed: Uint8Array): Promise<bigint> => (await proofSecret(seed)).reduce((v, b) => (v << 8n) | BigInt(b), 0n)

/** The folder id the seed gives for a label: its main key's public key in base58 (keys/). */
export const folderFor = async (seed: Uint8Array, label: string): Promise<string> => base58.encode((await mainKey(seed, label)).publicKey)

/** Is this a folder id in its one spelling: 32 bytes in base58? */
export function isFolderId(folder: unknown): folder is string {
  try {
    return typeof folder === 'string' && base58.decode(folder).length === 32 && base58.encode(base58.decode(folder)) === folder
  } catch {
    return false
  }
}

/**
 * What a proof was made for, as one number: keys/'s textHash of the canonical JSON (RFC 8785) of
 * `{ folder }`, for a verification proof kept in that folder, or of `{ folder, time, to }`, for a
 * proof made for one reader at one time. `folder` is the folder id; the time is in whole
 * milliseconds since 1970, the maker's own; `to` is any text the reader knows as itself, the main
 * way the reader's folder id.
 */
export function madeForOf(folder: string, reader?: Reader): bigint {
  if (!isFolderId(folder)) throw new Error('a folder id is 32 bytes in base58')
  if (reader === undefined) return hashNumber(JSON.stringify({ folder }))
  const { time, to } = reader
  if (!Number.isSafeInteger(time) || time < 0) throw new RangeError('a time is whole milliseconds, 0 to 2^53 - 1')
  if (!isText(to)) throw new Error('to is text')
  // RFC 8785 for these two shapes: their keys in order, a folder id in base58 and a time's digits as
  // they are, and `to` as JSON.stringify writes a well-formed text, which is RFC 8785's own way.
  return hashNumber(JSON.stringify({ folder, time, to }))
}

/**
 * What the verification proof's circuit takes, and the public numbers it gives, in the circuit's
 * order: the profile id's number, the label's hash, the key's x and y, the name hash, made for.
 * Nothing is checked: the proofs check first; this is exported for tests that drive the circuit
 * themselves.
 */
export function verificationInput(secret: bigint, read: Read, label: string, number: bigint, madeFor: bigint): { input: Record<string, bigint>; publicNumbers: bigint[] } {
  const labelHash = hashNumber(TEXT.profile(label))
  const publicNumbers = [number, labelHash, read.point[0], read.point[1], read.nameHash, madeFor]
  // `proofNumber` is the circuits' own name for the profile id's number: a name baked into
  // facts.circom, whose setup stays, so verification.circom takes it too.
  const input = { proofNumber: number, labelHash, keyX: read.point[0], keyY: read.point[1], nameHash: read.nameHash, madeFor, secret, facts: read.facts, R8x: read.signed.R8[0], R8y: read.signed.R8[1], S: read.signed.S }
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
 * Prove for one profile, made for its own folder, or for that folder and one reader at one time.
 * Refuses a signature `signatureFor` refuses, and a time or reader in any other spelling, before
 * proving.
 */
async function proveFor(input: { seed: Uint8Array; signature: VerifierSignature; label: string; artifacts: Artifacts }, reader?: Reader) {
  const read = await signatureFor(input.seed, input.signature)
  const id = await profileId(input.seed, input.label)
  const madeFor = madeForOf(await folderFor(input.seed, input.label), reader)
  const { input: signals, publicNumbers } = verificationInput(await secretNumber(input.seed), read, input.label, profileIdNumber(id), madeFor)
  return { read, profileId: id, proof: await prove(signals, publicNumbers, input.artifacts) }
}

/**
 * Make the verification proof for one profile, on the device, from the seed and a verifier's
 * signature: the entry the profile's folder keeps it as, made for that folder, the one the seed
 * gives for the label.
 */
export async function verificationProof(input: { seed: Uint8Array; signature: VerifierSignature; label: string; artifacts: Artifacts }): Promise<{ path: string; body: VerificationBody }> {
  const { read, profileId, proof } = await proveFor(input)
  return { path: `${VERIFICATION_PATH}/${read.json.key}`, body: { name: read.json.name, profileId, version: VERIFICATION_VERSION, proof } }
}

/**
 * Make a verification proof for one reader at one time, on the device: made for the profile's own
 * folder, `to` and `time`. It travels, the main way as a message's body.
 */
export async function verificationProofFor(input: { seed: Uint8Array; signature: VerifierSignature; label: string; time: number; to: string; artifacts: Artifacts }): Promise<VerificationProofBody> {
  const { read, profileId, proof } = await proveFor(input, { time: input.time, to: input.to })
  return { verificationProof: { key: read.json.key, name: read.json.name, profileId, version: VERIFICATION_VERSION, time: input.time, to: input.to, proof } }
}

/**
 * Does this verification proof entry hold in this folder, for this label: did the key its path names
 * sign, under the name its body says, for the number the same proof secret gives at that name, and
 * was it made for this folder? The folder is the one the reader read the entry in, and the label is
 * what that folder's profile entry states, never the entry's. Gives the key, the name and the
 * profile id when it holds; `{ unknownVersion }` for a version this library does not know; null for
 * anything else.
 */
export async function checkVerificationProof(input: { path: string; body: unknown; folder: string; label: string }): Promise<Verified | UnknownVersion | null> {
  try {
    const { path, body, folder, label } = input
    if (typeof path !== 'string' || !path.startsWith(`${VERIFICATION_PATH}/`)) return null
    const key = path.slice(VERIFICATION_PATH.length + 1)
    const point = pointOf(key)
    if (!isObject(body) || typeof body.version !== 'string') return null
    if (body.version !== VERIFICATION_VERSION) return { unknownVersion: body.version }
    const { name, profileId, proof } = body
    if (!isText(name) || !isProof(proof) || !isText(label)) return null
    const shown = [profileIdNumber(profileId as string), hashNumber(TEXT.profile(label)), point[0], point[1], hashNumber(TEXT.verifier(name)), madeForOf(folder)]
    return (await holds(VERIFICATION_PROOF_KEY, shown, proof)) ? { key, name, profileId: profileId as string } : null
  } catch {
    return null
  }
}

/**
 * Does this verification proof, made for one reader at one time, hold from this folder, for this
 * label, for this reader, made no earlier than `oldest`? The folder is the one it came from, the
 * main way the sender's in the message that carried it; the label is what that folder's profile
 * entry states; `to` is any text the reader knows as itself, the main way the reader's folder id.
 * Gives the proof when it holds; `{ unknownVersion }` for a version this library does not know;
 * null for anything else.
 */
export async function checkVerificationProofFor(input: {
  body: unknown
  folder: string
  label: string
  to: string
  oldest: number
}): Promise<VerificationProofBody['verificationProof'] | UnknownVersion | null> {
  try {
    const proof = isObject(input.body) ? input.body.verificationProof : undefined
    if (!isObject(proof) || typeof proof.version !== 'string') return null
    if (proof.version !== VERIFICATION_VERSION) return { unknownVersion: proof.version }
    const read = readMadeFor(proof, input)
    const shown = [...read.numbers, read.madeFor]
    if (!(await holds(VERIFICATION_PROOF_KEY, shown, read.fields.proof))) return null
    const { key, name, profileId, version, time, to } = read.fields
    return { key, name, profileId, version, time, to, proof: read.fields.proof }
  } catch {
    return null
  }
}

/**
 * The fields a proof made for one reader carries, each in its one spelling, checked against what the
 * reader knows: the folder it came from, the label, whom it knows itself as, and the oldest time it
 * accepts. Gives the fields, the first five public numbers and made for. Any other field is skipped;
 * anything else throws.
 */
export function readMadeFor(value: { [key: string]: unknown }, reader: { folder: string; label: string; to: string; oldest: number }) {
  const { key, name, profileId, version, time, to, proof } = value
  const point = pointOf(key)
  if (!isText(name) || !isText(to) || typeof version !== 'string' || !isText(reader.label)) throw new Error('name, version, to and the label are text')
  if (!isProof(proof)) throw new Error('proof is its 256 bytes in base64url')
  const madeFor = madeForOf(reader.folder, { time: time as number, to }) // refuses a time that is not whole milliseconds, and a folder that is not a folder id
  if (to !== reader.to || !Number.isSafeInteger(reader.oldest) || (time as number) < reader.oldest) throw new Error('made for another reader, or before the oldest time the reader accepts')
  const numbers = [profileIdNumber(profileId as string), hashNumber(TEXT.profile(reader.label)), point[0], point[1], hashNumber(TEXT.verifier(name))]
  return { fields: { key: key as string, name, profileId: profileId as string, version, time: time as number, to, proof: proof as string }, numbers, madeFor }
}
