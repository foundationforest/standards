// Shared test fixtures: keys/'s test person (seed 00 01 … 1f) and someone else, an index and another
// index, a reports list and a trust list holding lines for both people, the setups' files, and
// folders as hosts/ writes them. Indexes derives no person's key itself: those come from keys/, as
// an app gets them.

import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { accessKey, mainKey, profileId } from '@foundationforest/keys'
import { type Entry, folderIdOf, listKey, profileEntry, viewFolder, type Body } from '@foundationforest/hosts'
import { type Line, indexKey, listBytes, readList } from '../src/index.ts'

const here = dirname(fileURLToPath(import.meta.url))
const setup = (name: string) => ({ wasm: join(here, `../proof/${name}/setup/${name}.wasm`), zkey: join(here, `../proof/${name}/setup/${name}.zkey`) })
export const REPORTS = setup('reports')
export const TRUST = setup('trust')

export const SEED = Uint8Array.from({ length: 32 }, (_, i) => i)
/** Someone else, with their own seed. */
export const THEIR_SEED = new Uint8Array(32).fill(9)

export const LABEL = 'tutoring/tutor'
export const OTHER_LABEL = 'tutoring/student'
export const PEOPLE = 'people'

/** The index, and another one. */
export const index = indexKey(new Uint8Array(32).fill(7))
export const otherIndex = indexKey(new Uint8Array(32).fill(8))

/** The labels the reports list's signing names: two slices of four, the last with two blanks. */
export const LABELS = [PEOPLE, LABEL, OTHER_LABEL, 'rooms/host', 'rooms/guest', 'jobs/worker']

export const T0 = Date.UTC(2026, 11, 11, 12, 0, 0)
export const DAYS = 30

const id = (seed: Uint8Array, label: string) => profileId(seed, label)

/** My reports: 2 under tutoring/tutor and 1 under tutoring/student, in the first slice; 5 under rooms/guest, in the second. */
export const MINE = { [LABEL]: 2, [OTHER_LABEL]: 1, 'rooms/guest': 5 }
export const MY_TOTAL = 8
/** Theirs: 7 under tutoring/tutor, and 3 under a label the signing does not name. */
export const THEIRS = { [LABEL]: 7, 'cars/driver': 3 }

export const REPORT_LINES: Line[] = [
  ...(await Promise.all(Object.entries(MINE).map(async ([label, n]) => ({ profileId: await id(SEED, label), numbers: [n] })))),
  ...(await Promise.all(Object.entries(THEIRS).map(async ([label, n]) => ({ profileId: await id(THEIR_SEED, label), numbers: [n] })))),
]

/** Trust: my People profile's numbers, and theirs. */
export const MY_TRUST = [80, 3, 12]
export const THEIR_TRUST = [40, 1, 2]
export const TRUST_LINES: Line[] = [
  { profileId: await id(SEED, PEOPLE), numbers: MY_TRUST },
  { profileId: await id(THEIR_SEED, PEOPLE), numbers: THEIR_TRUST },
]

export const reportsBytes = (lines = REPORT_LINES, key = index, labels = LABELS, time = T0) => listBytes(key, { kind: 'reports', lines, time, days: DAYS, labels })
export const trustBytes = (lines = TRUST_LINES, key = index, time = T0) => listBytes(key, { kind: 'trust', lines, time, days: DAYS })
export const REPORTS_LIST = readList(reportsBytes(), index.key)
export const TRUST_LIST = readList(trustBytes(), index.key)

export const PROFILE_ID = await profileId(SEED, LABEL)
/** The other person's profile id under the same label. */
export const THEIR_PROFILE_ID = await profileId(THEIR_SEED, LABEL)

const HOST = 'https://host-a.example'

/**
 * A profile's folder: its profile entry, stating its label and no profile id, the proofs carrying
 * theirs; and its writer for other entries. The label is its own unless given.
 */
export async function folderOf(seed: Uint8Array, label: string, stated = label) {
  const main = await mainKey(seed, label)
  const folder = folderIdOf(main.publicKey)
  const keyId = '000102030405060708090a0b0c0d0e0f'
  const key = await accessKey(main.secret, keyId)
  const profile = profileEntry(main, { hosts: [HOST], label: stated, keys: [listKey(key, keyId, ['write']) as unknown as Body] }, T0)
  const writer = { folder, id: keyId, key }
  /** The folder as a reader sees it, holding these entries too: its folder id, and the label its profile entry states. */
  const read = async (...more: Entry[]) => {
    const view = viewFolder(folder, [profile, ...more], T0)
    const body = view.profile!.fields.body!
    return { view, shown: { folder, label: body.label as string } }
  }
  return { main, folder, writer, read }
}

/** snarkjs keeps its BN254 curve, and the curve's worker threads, alive in a global of ffjavascript's. */
export const stopCurve = () => (globalThis as { curve_bn128?: { terminate(): Promise<void> } }).curve_bn128?.terminate()

/** What circom's witness generator says when a constraint does not hold: there is nothing to prove. */
export const NO_WITNESS = /Assert Failed/
