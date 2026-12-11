// The trust proof (../README.md, The trust proof): "my profile under this label is on this index's
// trust list with these numbers; and the profile this is shown on is another of mine." Groth16 on
// BN254; the circuit is proof/trust/trust.circom.
//
// Made for the folder of the profile it is shown on, it is kept there at proof/trust/<index key>:
//   body: { signing, version, from, numbers, proof }
// `from` is the label the numbers are copied from; which profile under it is not shown. The body
// carries no folder, no label and no profile id: a reader takes the folder from where it read the
// entry, the label from that folder's profile entry, and the profile id from a verification proof
// it trusts.

import { TEXT, profileId, profileIdNumber } from '@foundationforest/keys'
import { bytesOf } from '@foundationforest/hosts'
import { type Artifacts, type UnknownVersion, madeForOf } from '@foundationforest/verifiers'
import { poseidon2 } from 'poseidon-lite/poseidon2'
import { keyBytes } from './key.ts'
import { BOUND, type List, WIDTH } from './list.ts'
import { holds, isProof, prove } from './proof.ts'
import { folderFor, hashNumber, secretNumber } from './secret.ts'
import { isObject, isText, readSigning } from './signing.ts'
import { TRUST_PROOF_KEY } from './trust-key.ts'

/**
 * The name of the circuit and the setup this library proves and checks with: the setup recorded in
 * proof/trust/setup/setup.json. A new setup is a new name.
 */
export const TRUST_VERSION = '1'

/** Where a profile's folder keeps its trust proofs: `proof/trust/<index key>`. */
export const TRUST_PATH = 'proof/trust'

/** A trust proof's entry body, kept in the folder it was made for. */
export type TrustBody = {
  /** The signing it was made on: its bytes in base64url without padding. */
  signing: string
  /** The name of the circuit and setup it was made with. */
  version: string
  /** The label of the profile the numbers are copied from. */
  from: string
  /** The numbers, as the list holds them for that profile. */
  numbers: number[]
  /** The proof. */
  proof: string
}

/** What a reader learns from a trust proof that holds. */
export type Trust = {
  /** The index key that signed the list. */
  key: string
  /** The label of the person's profile the numbers are copied from. */
  from: string
  /** The numbers, as the list holds them for that profile: what they mean is the index's. */
  numbers: number[]
  /** When the index signed the list, in whole milliseconds since 1970: the index's word. */
  time: number
  /** How many days after `time` the index counts a proof made on it. */
  days: number
}

/**
 * What the trust proof's circuit takes, and the public numbers it gives, in the circuit's order: the
 * numbers, the hash of the label they come from, root, profile id, label hash, made for. Nothing is
 * checked: `trustProof` checks first; this is exported for tests that drive the circuit themselves.
 */
export function trustInput(
  secret: bigint,
  list: Pick<List, 'root' | 'lookup'>,
  input: { from: string; label: string; profileId: bigint; madeFor: bigint },
): { input: Record<string, unknown>; publicNumbers: bigint[]; numbers: number[]; listed: boolean } {
  const fromHash = hashNumber(TEXT.profile(input.from))
  const labelHash = hashNumber(TEXT.profile(input.label))
  const found = list.lookup(poseidon2([secret, fromHash]))
  const numbers = found.leaf.numbers
  return {
    input: {
      numbers,
      fromHash,
      root: list.root,
      profileId: input.profileId,
      labelHash,
      madeFor: input.madeFor,
      secret,
      next: found.leaf.next,
      pathIndex: found.index,
      pathSiblings: found.siblings,
    },
    publicNumbers: [...numbers.map(BigInt), fromHash, list.root, input.profileId, labelHash, input.madeFor],
    numbers,
    listed: found.listed,
  }
}

/**
 * Make the trust proof for the profile under `label`, copying the numbers a trust list the app has
 * taken in (`readList`) holds for the person's profile under `from`, on the device: the entry that
 * profile's folder keeps it as, made for that folder, the one the seed gives for the label. Refuses
 * a reports list, one label for both, and a profile under `from` the list does not hold.
 */
export async function trustProof(input: { seed: Uint8Array; list: List; from: string; label: string; artifacts: Artifacts }): Promise<{ path: string; body: TrustBody }> {
  const { seed, list, from, label } = input
  if (list.kind !== 'trust') throw new Error('a trust proof is made on a trust list')
  if (!isText(from) || !isText(label)) throw new Error('a label is text')
  if (from === label) throw new Error('a trust proof is shown on another profile than the one its numbers come from')
  const id = await profileId(seed, label)
  const made = trustInput(await secretNumber(seed), list, { from, label, profileId: profileIdNumber(id), madeFor: madeForOf(await folderFor(seed, label)) })
  if (!made.listed) throw new Error(`the list does not hold the profile under ${from}`)
  const proof = await prove(made.input, made.publicNumbers, input.artifacts)
  return { path: `${TRUST_PATH}/${list.key}`, body: { signing: list.signing, version: TRUST_VERSION, from, numbers: made.numbers, proof } }
}

/**
 * Does this trust proof entry hold in this folder, for this label and this profile id: did the
 * index key its path names sign the trust list it carries, and does the proof hold for its numbers,
 * copied from the person's profile under `from`, another label than this one, on that list's root,
 * for this profile id, made for this folder? The folder is the one the reader read the entry in,
 * the label is what that folder's profile entry states, and the profile id is the one a
 * verification proof the reader trusts gave it, in that folder: without one, a proof from any seed
 * holds. Gives what it shows when it holds, `{ unknownVersion }` for a version this library does
 * not know, and null for anything else. A field of the body it does not know is skipped. An old
 * proof still holds: `time` and `days` say how old.
 */
export async function checkTrustProof(input: { path: string; body: unknown; folder: string; label: string; profileId: string }): Promise<Trust | UnknownVersion | null> {
  try {
    const { path, body, folder, label } = input
    if (typeof path !== 'string' || !path.startsWith(`${TRUST_PATH}/`)) return null
    // What the reader brings, and the path's key, before the version: a version the reader does not
    // know is an answer only for an entry it could otherwise check.
    const key = path.slice(TRUST_PATH.length + 1)
    const publicKey = keyBytes(key)
    const madeFor = madeForOf(folder)
    if (!isText(label)) return null
    const id = profileIdNumber(input.profileId)
    if (!isObject(body) || typeof body.version !== 'string') return null
    if (body.version !== TRUST_VERSION) return { unknownVersion: body.version }
    const signingBytes = bytesOf(body.signing)
    const { from, numbers } = body
    if (!signingBytes || !isText(from) || from === label || !isProof(body.proof)) return null
    if (!Array.isArray(numbers) || numbers.length !== WIDTH.trust || !numbers.every((n) => Number.isSafeInteger(n) && n >= 0 && n < BOUND)) return null
    const signing = readSigning(signingBytes, publicKey)
    if (signing.kind !== 'trust') return null
    const publicNumbers = [...numbers.map(BigInt), hashNumber(TEXT.profile(from)), signing.root, id, hashNumber(TEXT.profile(label)), madeFor]
    if (!(await holds(TRUST_PROOF_KEY, publicNumbers, body.proof))) return null
    return { key, from, numbers: [...numbers], time: signing.time, days: signing.days }
  } catch {
    return null
  }
}
