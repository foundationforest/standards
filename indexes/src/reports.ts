// The reports proof (../README.md, The reports proof): "for each of these labels, the reports this
// list holds on my profile id under it are counted, and they add up to this total; and the profile
// this is shown on is mine." Groth16 on BN254; the circuit is proof/reports/reports.circom.
//
// The labels are the ones the index's signing names, in order, REPORTS_SLOTS a proof: one proof, a
// slice, for each REPORTS_SLOTS of them, the last filled with blanks. Made for the folder of the
// profile it is shown on, it is kept there at proof/reports/<index key>:
//   body: { signing, profileId, version, slices: [{ total, proof }, …] }
// It carries no folder and no label: a reader takes the folder from where it read the entry, and the
// label from that folder's profile entry.

import { TEXT, profileId, profileIdNumber } from '@foundationforest/keys'
import { bytesOf } from '@foundationforest/hosts'
import { type Artifacts, type UnknownVersion, madeForOf } from '@foundationforest/verifiers'
import { poseidon2 } from 'poseidon-lite/poseidon2'
import { poseidon4 } from 'poseidon-lite/poseidon4'
import { poseidon8 } from 'poseidon-lite/poseidon8'
import { keyBytes } from './key.ts'
import { BOUND, type List } from './list.ts'
import { holds, isProof, prove } from './proof.ts'
import { REPORTS_PROOF_KEY } from './reports-key.ts'
import { folderFor, hashNumber, secretNumber } from './secret.ts'
import { isObject, isText, readSigning } from './signing.ts'

/**
 * The name of the circuit and the setup this library proves and checks with: the setup recorded in
 * proof/reports/setup/setup.json. A new setup is a new name.
 */
export const REPORTS_VERSION = '1'

/** Where a profile's folder keeps its reports proofs: `proof/reports/<index key>`. */
export const REPORTS_PATH = 'proof/reports'

/** How many labels one proof walks: the circuit's slots. */
export const REPORTS_SLOTS = 4

/** A reports proof's entry body, kept in the folder it was made for. */
export type ReportsBody = {
  /** The signing it was made on: its bytes in base64url without padding. */
  signing: string
  /** The profile id of the profile it is shown on, in base58. */
  profileId: string
  /** The name of the circuit and setup it was made with. */
  version: string
  /** One for each REPORTS_SLOTS of the signing's labels, in order: their total, and the proof. */
  slices: Array<{ total: number; proof: string }>
}

/** What a reader learns from a reports proof that holds. */
export type Reports = {
  /** The index key that signed the list. */
  key: string
  /** The profile id of the profile it is shown on. */
  profileId: string
  /** The reports on the person's profiles under the labels, added up. */
  total: number
  /** The labels walked, as the signing names them. */
  labels: string[]
  /** When the index signed the list, in whole milliseconds since 1970: the index's word. */
  time: number
  /** How many days after `time` the index counts a proof made on it. */
  days: number
}

/** The labels of one slice, as one number: Poseidon of their hashes, in order, then 0s. */
export function labelsNumber(labels: string[], slots = REPORTS_SLOTS): bigint {
  const hashes = [...labels.map((label) => hashNumber(TEXT.profile(label))), ...Array<bigint>(slots - labels.length).fill(0n)]
  if (slots === 4) return poseidon4(hashes)
  if (slots === 8) return poseidon8(hashes)
  throw new RangeError('4 or 8 slots')
}

/** The signing's labels, cut in slices of REPORTS_SLOTS, in order. */
export function slicesOf(labels: string[], slots = REPORTS_SLOTS): string[][] {
  const out: string[][] = []
  for (let i = 0; i < labels.length; i += slots) out.push(labels.slice(i, i + slots))
  return out
}

/**
 * What the reports proof's circuit takes for one slice, and the public numbers it gives, in the
 * circuit's order: total, labels, root, profile id, label hash, made for. Nothing is checked:
 * `reportsProof` checks first; this is exported for tests that drive the circuit themselves.
 */
export function reportsInput(
  secret: bigint,
  list: Pick<List, 'root' | 'lookup'>,
  input: { slice: string[]; label: string; profileId: bigint; madeFor: bigint; slots?: number },
): { input: Record<string, unknown>; publicNumbers: bigint[]; total: number } {
  const slots = input.slots ?? REPORTS_SLOTS
  const hashes = [...input.slice.map((label) => hashNumber(TEXT.profile(label))), ...Array<bigint>(slots - input.slice.length).fill(0n)]
  // Each slot's profile id, as the circuit works it out from its label hash, a blank's too: it is
  // looked up like any other, and counts 0.
  const found = hashes.map((hash) => ({ hash, ...list.lookup(poseidon2([secret, hash])) }))
  const total = found.reduce((sum, f) => sum + (f.listed && f.hash !== 0n ? f.leaf.numbers[0]! : 0), 0)
  const labelHash = hashNumber(TEXT.profile(input.label))
  const labels = labelsNumber(input.slice, slots)
  return {
    input: {
      labels,
      root: list.root,
      profileId: input.profileId,
      labelHash,
      madeFor: input.madeFor,
      secret,
      slotLabels: hashes,
      leafNumbers: found.map((f) => f.leaf.number),
      leafNexts: found.map((f) => f.leaf.next),
      leafReports: found.map((f) => f.leaf.numbers[0]),
      pathIndices: found.map((f) => f.index),
      pathSiblings: found.map((f) => f.siblings),
    },
    publicNumbers: [BigInt(total), labels, list.root, input.profileId, labelHash, input.madeFor],
    total,
  }
}

/**
 * Make the reports proof for the profile under `label`, on the device, on a reports list the app
 * has taken in (`readList`): the entry that profile's folder keeps it as, made for that folder, the
 * one the seed gives for the label. Refuses a trust list.
 */
export async function reportsProof(input: { seed: Uint8Array; list: List; label: string; artifacts: Artifacts }): Promise<{ path: string; body: ReportsBody }> {
  const { seed, list, label } = input
  if (list.kind !== 'reports') throw new Error('a reports proof is made on a reports list')
  if (!isText(label)) throw new Error('a label is text')
  const secret = await secretNumber(seed)
  const id = await profileId(seed, label)
  const madeFor = madeForOf(await folderFor(seed, label))
  const slices: ReportsBody['slices'] = []
  for (const slice of slicesOf(list.labels)) {
    const made = reportsInput(secret, list, { slice, label, profileId: profileIdNumber(id), madeFor })
    slices.push({ total: made.total, proof: await prove(made.input, made.publicNumbers, input.artifacts) })
  }
  return { path: `${REPORTS_PATH}/${list.key}`, body: { signing: list.signing, profileId: id, version: REPORTS_VERSION, slices } }
}

/**
 * Does this reports proof entry hold in this folder, for this label: did the index key its path
 * names sign the list it carries, does it hold one slice for each REPORTS_SLOTS of that list's
 * labels, in order, and does each hold for its total, on that list's root, for the profile id it
 * carries, made for this folder? The folder is the one the reader read the entry in, and the label
 * is what that folder's profile entry states. Gives what it shows when it holds, `{ unknownVersion }`
 * for a version this library does not know, and null for anything else. A field of the body it
 * does not know is skipped. An old proof still holds: `time` and `days` say how old.
 */
export async function checkReportsProof(input: { path: string; body: unknown; folder: string; label: string }): Promise<Reports | UnknownVersion | null> {
  try {
    const { path, body, folder, label } = input
    if (typeof path !== 'string' || !path.startsWith(`${REPORTS_PATH}/`)) return null
    const key = path.slice(REPORTS_PATH.length + 1)
    if (!isObject(body) || typeof body.version !== 'string') return null
    if (body.version !== REPORTS_VERSION) return { unknownVersion: body.version }
    const signingBytes = bytesOf(body.signing)
    if (!signingBytes || !isText(label)) return null
    const signing = readSigning(signingBytes, keyBytes(key))
    if (signing.kind !== 'reports') return null
    const id = profileIdNumber(body.profileId as string)
    const slices = slicesOf(signing.labels)
    const shown = body.slices
    if (!Array.isArray(shown) || shown.length !== slices.length) return null
    const labelHash = hashNumber(TEXT.profile(label))
    const madeFor = madeForOf(folder)
    let total = 0
    for (const [i, slice] of slices.entries()) {
      const one = shown[i]
      if (!isObject(one) || !isProof(one.proof)) return null
      const sum = one.total
      if (!Number.isSafeInteger(sum) || (sum as number) < 0 || (sum as number) > REPORTS_SLOTS * (BOUND - 1)) return null
      const publicNumbers = [BigInt(sum as number), labelsNumber(slice), signing.root, id, labelHash, madeFor]
      if (!(await holds(REPORTS_PROOF_KEY, publicNumbers, one.proof))) return null
      total += sum as number
    }
    return { key, profileId: body.profileId as string, total, labels: signing.labels, time: signing.time, days: signing.days }
  } catch {
    return null
  }
}
