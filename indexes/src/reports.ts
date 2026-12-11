// The reports proof (../README.md, The reports proof): "for each of these labels, the reports this
// list holds on my profile id under it are counted, and they add up to this total; and the profile
// this is shown on is mine." Groth16 on BN254; the circuit is proof/reports/reports.circom.
//
// The labels are the ones the index's signing names, in order, REPORTS_SLOTS a proof: one proof, a
// slice, for each REPORTS_SLOTS of them, the last filled with blanks. Each slice adds its counts to
// the hidden sum the slice before passed on, Poseidon(sum, blind), from Poseidon(0, 0) to
// Poseidon(total, 0), so the entry shows the total and nothing of any one slice. Made for the
// folder of the profile it is shown on, it is kept there at proof/reports/<index key>:
//   body: { signing, version, total, slices: [{ hiddenSum, proof }, …, { proof }] }
// It carries no folder, no label and no profile id: a reader takes the folder from where it read
// the entry, the label from that folder's profile entry, and the profile id from a verification
// proof it trusts.

import { BN254_R, TEXT, profileId, profileIdNumber } from '@foundationforest/keys'
import { bytesOf } from '@foundationforest/hosts'
import { type Artifacts, type UnknownVersion, madeForOf } from '@foundationforest/verifiers'
import { poseidon2 } from 'poseidon-lite/poseidon2'
import { poseidon4 } from 'poseidon-lite/poseidon4'
import { keyBytes } from './key.ts'
import { type List } from './list.ts'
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
  /** The name of the circuit and setup it was made with. */
  version: string
  /** The reports on the person's profiles under the signing's labels, added up. */
  total: number
  /**
   * One for each REPORTS_SLOTS of the signing's labels, in order: the hidden sum it passes on, as
   * decimal text, for each but the last, whose is Poseidon(total, 0); and the proof.
   */
  slices: Array<{ hiddenSum?: string; proof: string }>
}

/** What a reader learns from a reports proof that holds. */
export type Reports = {
  /** The index key that signed the list. */
  key: string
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
export function labelsNumber(labels: string[]): bigint {
  return poseidon4(slotHashes(labels))
}

/** The label hashes of one slice's slots, in order, then 0s for its blanks. */
function slotHashes(labels: string[]): bigint[] {
  return [...labels.map((label) => hashNumber(TEXT.profile(label))), ...Array<bigint>(REPORTS_SLOTS - labels.length).fill(0n)]
}

/** The signing's labels, cut in slices of REPORTS_SLOTS, in order. */
export function slicesOf(labels: string[]): string[][] {
  const out: string[][] = []
  for (let i = 0; i < labels.length; i += REPORTS_SLOTS) out.push(labels.slice(i, i + REPORTS_SLOTS))
  return out
}

/** A blind: 31 random bytes as a number, so always below BN254's order, fresh each time. */
function blind(): bigint {
  return crypto.getRandomValues(new Uint8Array(31)).reduce((n, b) => (n << 8n) | BigInt(b), 0n)
}

/** A hidden sum in its one spelling: decimal text, no leading zeros, below BN254's order. */
function hiddenSumOf(text: unknown): bigint {
  if (typeof text !== 'string' || !/^(0|[1-9][0-9]{0,76})$/.test(text) || BigInt(text) >= BN254_R) {
    throw new Error("a hidden sum is decimal text below BN254's order")
  }
  return BigInt(text)
}

/**
 * What the reports proof's circuit takes for one slice, and the public numbers it gives, in the
 * circuit's order: before, after, labels, root, profile id, label hash, made for. `sumIn` is the
 * sum the slice takes in, `blindIn` the blind that hid it and `blindOut` the one that hides what it
 * passes on; `counted` is the slice's own counts. Nothing is checked: `reportsProof` checks first;
 * this is exported for tests that drive the circuit themselves.
 */
export function reportsInput(
  secret: bigint,
  list: Pick<List, 'root' | 'lookup'>,
  input: { slice: string[]; label: string; profileId: bigint; madeFor: bigint; sumIn: bigint; blindIn: bigint; blindOut: bigint },
): { input: Record<string, unknown>; publicNumbers: bigint[]; counted: number; before: bigint; after: bigint } {
  const hashes = slotHashes(input.slice)
  // Each slot's profile id, as the circuit works it out from its label hash, a blank's too: it is
  // looked up like any other, and counts 0.
  const found = hashes.map((hash) => ({ hash, ...list.lookup(poseidon2([secret, hash])) }))
  const counted = found.reduce((sum, f) => sum + (f.listed && f.hash !== 0n ? f.leaf.numbers[0]! : 0), 0)
  const labelHash = hashNumber(TEXT.profile(input.label))
  const labels = labelsNumber(input.slice)
  const { sumIn, blindIn, blindOut } = input
  const before = poseidon2([sumIn, blindIn])
  const after = poseidon2([(sumIn + BigInt(counted)) % BN254_R, blindOut])
  return {
    input: {
      before,
      after,
      labels,
      root: list.root,
      profileId: input.profileId,
      labelHash,
      madeFor: input.madeFor,
      secret,
      sumIn,
      blindIn,
      blindOut,
      slotLabels: hashes,
      leafNumbers: found.map((f) => f.leaf.number),
      leafNexts: found.map((f) => f.leaf.next),
      leafReports: found.map((f) => f.leaf.numbers[0]),
      pathIndices: found.map((f) => f.index),
      pathSiblings: found.map((f) => f.siblings),
    },
    publicNumbers: [before, after, labels, list.root, input.profileId, labelHash, input.madeFor],
    counted,
    before,
    after,
  }
}

/**
 * Make the reports proof for the profile under `label`, on the device, on a reports list the app
 * has taken in (`readList`): the entry that profile's folder keeps it as, made for that folder, the
 * one the seed gives for the label. Refuses a trust list, and a label the list's signing does not
 * name: shown on such a profile, the total would leave out that profile's own reports.
 */
export async function reportsProof(input: { seed: Uint8Array; list: List; label: string; artifacts: Artifacts }): Promise<{ path: string; body: ReportsBody }> {
  const { seed, list, label } = input
  if (list.kind !== 'reports') throw new Error('a reports proof is made on a reports list')
  if (!isText(label)) throw new Error('a label is text')
  if (!list.labels.includes(label)) throw new Error('a reports proof is shown on a profile whose label the signing names')
  const secret = await secretNumber(seed)
  const id = await profileId(seed, label)
  const madeFor = madeForOf(await folderFor(seed, label))
  const cut = slicesOf(list.labels)
  const slices: ReportsBody['slices'] = []
  let sum = 0n
  let blindIn = 0n
  for (const [i, slice] of cut.entries()) {
    // Each hidden sum but the last gets a blind of its own, fresh for this proof, never worked out
    // from the seed: proofs on one signing in two of the person's folders would otherwise carry the
    // same hidden sums, and tie the two profiles together. The last is 0: the total is shown.
    const last = i === cut.length - 1
    const blindOut = last ? 0n : blind()
    const made = reportsInput(secret, list, { slice, label, profileId: profileIdNumber(id), madeFor, sumIn: sum, blindIn, blindOut })
    const proof = await prove(made.input, made.publicNumbers, input.artifacts)
    slices.push(last ? { proof } : { hiddenSum: made.after.toString(), proof })
    sum += BigInt(made.counted)
    blindIn = blindOut
  }
  return { path: `${REPORTS_PATH}/${list.key}`, body: { signing: list.signing, version: REPORTS_VERSION, total: Number(sum), slices } }
}

/**
 * Does this reports proof entry hold in this folder, for this label and this profile id: did the
 * index key its path names sign the list it carries, does it hold one slice for each REPORTS_SLOTS
 * of that list's labels, in order, each on that list's root, for this profile id, made for this
 * folder, and do the slices' hidden sums run from 0 to the total it states? The folder is the one
 * the reader read the entry in, the label is what that folder's profile entry states, and the
 * profile id is the one a verification proof the reader trusts gave it, in that folder: without
 * one, a proof from any seed holds. Gives what it shows when it holds, `{ unknownVersion }` for a
 * version this library does not know, and null for anything else. A field of the body it does not
 * know is skipped. An old proof still holds: `time` and `days` say how old.
 */
export async function checkReportsProof(input: { path: string; body: unknown; folder: string; label: string; profileId: string }): Promise<Reports | UnknownVersion | null> {
  try {
    const { path, body, folder, label } = input
    if (typeof path !== 'string' || !path.startsWith(`${REPORTS_PATH}/`)) return null
    // What the reader brings, and the path's key, before the version: a version the reader does not
    // know is an answer only for an entry it could otherwise check.
    const key = path.slice(REPORTS_PATH.length + 1)
    const publicKey = keyBytes(key)
    const madeFor = madeForOf(folder)
    if (!isText(label)) return null
    const id = profileIdNumber(input.profileId)
    if (!isObject(body) || typeof body.version !== 'string') return null
    if (body.version !== REPORTS_VERSION) return { unknownVersion: body.version }
    const signingBytes = bytesOf(body.signing)
    if (!signingBytes) return null
    const signing = readSigning(signingBytes, publicKey)
    // Shown only on a profile whose label the signing names, so that profile's own reports are in
    // the total.
    if (signing.kind !== 'reports' || !signing.labels.includes(label)) return null
    const total = body.total
    if (typeof total !== 'number' || !Number.isSafeInteger(total) || total < 0) return null
    const slices = slicesOf(signing.labels)
    const shown = body.slices
    if (!Array.isArray(shown) || shown.length !== slices.length) return null
    const labelHash = hashNumber(TEXT.profile(label))
    // The hidden sums run from Poseidon(0, 0), which the first slice takes in, through each one the
    // entry states, which the next slice takes in, to Poseidon(total, 0), which the last passes on.
    let before = poseidon2([0n, 0n])
    for (const [i, slice] of slices.entries()) {
      const one = shown[i]
      if (!isObject(one) || !isProof(one.proof)) return null
      const after = i === slices.length - 1 ? poseidon2([BigInt(total), 0n]) : hiddenSumOf(one.hiddenSum)
      const publicNumbers = [before, after, labelsNumber(slice), signing.root, id, labelHash, madeFor]
      if (!(await holds(REPORTS_PROOF_KEY, publicNumbers, one.proof))) return null
      before = after
    }
    return { key, total, labels: signing.labels, time: signing.time, days: signing.days }
  } catch {
    return null
  }
}
