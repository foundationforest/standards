// Shared test fixtures: keys/'s test person (seed 00 01 … 1f) and someone else, two verifiers and a
// stranger's key, a facts list, signatures, the setups' files, and folders as hosts/ writes them.
// Verifiers derives no person's key itself: those come from keys/, as an app gets them.

import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { accessKey, mainKey, mainKeyProof, profileId, proofNumber, verifierNumber } from '@foundationforest/keys'
import { type Entry, entry, folderIdOf, listKey, profileEntry, profileOf, viewFolder, type Body } from '@foundationforest/hosts'
import { type Fact, type VerifierSignature, factsNumber, signPerson, verifierKey } from '../src/index.ts'

const here = dirname(fileURLToPath(import.meta.url))
const setup = (name: string) => ({ wasm: join(here, `../proof/${name}/setup/${name}.wasm`), zkey: join(here, `../proof/${name}/setup/${name}.zkey`) })
export const VERIFICATION = setup('verification')
export const FACTS = setup('facts')
const MAIN_KEY = { wasm: join(here, '../../keys/proof/setup/main-key.wasm'), zkey: join(here, '../../keys/proof/setup/main-key.zkey') }

/** keys/'s pinned vectors: its test seed, its profiles and its two verifier names. */
export const KEYS = JSON.parse(readFileSync(join(here, '../../keys/test/vectors.json'), 'utf8'))
export const SEED = Uint8Array.from({ length: 32 }, (_, i) => i)
/** Someone else, with their own seed. */
export const THEIR_SEED = new Uint8Array(32).fill(9)

export const LABEL = 'tutoring/tutor'
export const OTHER_LABEL = 'tutoring/student'
export const NAME: string = KEYS.verifiers[0].name
export const OTHER_NAME: string = KEYS.verifiers[1].name

/** The verifier that checked them, another verifier, and a key nobody trusts. */
export const verifier = verifierKey(new Uint8Array(32).fill(1))
export const otherVerifier = verifierKey(new Uint8Array(32).fill(2))
export const stranger = verifierKey(new Uint8Array(32).fill(3))

/** A facts list with fixed salts, so the vectors stay the same. */
export const LIST: Fact[] = [
  { name: 'given name', value: 'Ana', salt: '1111' },
  { name: 'nationality', value: 'ES', salt: '2222' },
  { name: 'born', value: '1990-04-01', salt: '3333' },
]

/** What a verifier signs for a person: their number at it, and the facts list's number. */
export const signFor = async (seed: Uint8Array, key = verifier, name = NAME): Promise<VerifierSignature> =>
  signPerson(key, { name, number: await verifierNumber(seed, name), facts: factsNumber(LIST), factList: LIST })

export const SIGNATURE = await signFor(SEED)
export const THEIR_SIGNATURE = await signFor(THEIR_SEED)

export const PROOF_NUMBER = await proofNumber(SEED, LABEL)

export const T0 = Date.UTC(2026, 11, 7, 12, 0, 0)
const HOST = 'https://host-a.example'

/** A profile's folder: its profile entry, stating its label and profile id, and its main key proof; its writer for other entries. */
export async function folderOf(seed: Uint8Array, label: string) {
  const main = await mainKey(seed, label)
  const folder = folderIdOf(main.publicKey)
  const id = '000102030405060708090a0b0c0d0e0f'
  const key = await accessKey(main.secret, id)
  const proof = await mainKeyProof(seed, label, main.publicKey, MAIN_KEY)
  const profile = profileEntry(main, { hosts: [HOST], label, profileId: await profileId(seed, label), keys: [listKey(key, id, ['write']) as unknown as Body] }, T0)
  const writer = { folder, id, key }
  const proofEntry = entry(writer, 'proof/main-key', { proof: base64url(proof.proof), proofNumber: proof.proofNumber.toString() }, T0)
  /** The folder as a reader sees it, holding these entries too, and what profile it shows. */
  const read = async (...more: Entry[]) => {
    const view = viewFolder(folder, [profile, proofEntry, ...more], T0)
    return { view, shown: (await profileOf(view))! }
  }
  return { main, folder, writer, read }
}

export function base64url(bytes: Uint8Array): string {
  let text = ''
  for (const b of bytes) text += String.fromCharCode(b)
  return btoa(text).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

/** snarkjs keeps its BN254 curve, and the curve's worker threads, alive in a global of ffjavascript's. */
export const stopCurve = () => (globalThis as { curve_bn128?: { terminate(): Promise<void> } }).curve_bn128?.terminate()

/** What circom's witness generator says when a constraint does not hold: there is nothing to prove. */
export const NO_WITNESS = /Assert Failed/
