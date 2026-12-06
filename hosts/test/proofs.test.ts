// The main key proof entry: a reader takes a folder's profile id only when the proof at
// `proof/main-key` checks for what its profile entry states and for its own folder id. The proof is a
// real one, made by scripts/main-key-proof.ts and committed.

import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { after, test } from 'node:test'
import { accessKey } from '@foundationforest/keys'
import { b64u } from '../src/bytes.ts'
import { type Body, entry, folderIdOf, profileEntry } from '../src/entry.ts'
import { MAIN_KEY_PROOF_PATH, mainKeyProofBody, profileOf } from '../src/proofs.ts'
import { viewFolder } from '../src/view.ts'
import { FOLDER, KEYS, PHONE, T0, asPhone, listed, other, profile, profileBody } from './fixtures.ts'

after(() => (globalThis as { curve_bn128?: { terminate(): Promise<void> } }).curve_bn128?.terminate())

const FIXTURE = JSON.parse(readFileSync(new URL('./main-key-proof.json', import.meta.url), 'utf8'))
const proofBody = mainKeyProofBody({ proof: b64u.decode(FIXTURE.proof), proofNumber: BigInt(FIXTURE.proofNumber) })
const stated = { label: FIXTURE.label, profileId: FIXTURE.profileId }
const shown = (body: Body, proof: Body | null = proofBody) =>
  profileOf(viewFolder(FOLDER, [profile(profileBody('x', { keys: [listed(['write'])], extra: body }), T0), ...(proof ? [entry(asPhone, MAIN_KEY_PROOF_PATH, proof, T0)] : [])], T0))

test("a folder shows its profile id when the main key proof checks for what its profile entry states", async () => {
  assert.equal(FIXTURE.profileId, KEYS.profiles.find((p: { label: string }) => p.label === 'tutoring/tutor').id)
  assert.deepEqual(await shown(stated), { profileId: FIXTURE.profileId, label: FIXTURE.label, proofNumber: BigInt(FIXTURE.proofNumber) })
  assert.equal(String(BigInt(FIXTURE.proofNumber)), KEYS.profiles.find((p: { label: string }) => p.label === 'tutoring/tutor').proofNumber)
})

test('and not otherwise: another label, another profile id, no proof, a deleted proof, a proof number in another spelling', async () => {
  const student = KEYS.profiles.find((p: { label: string }) => p.label === 'tutoring/student').id
  assert.equal(await shown({ ...stated, label: 'tutoring/student' }), null)
  assert.equal(await shown({ ...stated, profileId: student }), null)
  assert.equal(await shown({ label: FIXTURE.label }), null, 'no profile id stated')
  assert.equal(await shown(stated, null), null)
  assert.equal(await shown(stated, { ...proofBody, proofNumber: '0' + FIXTURE.proofNumber }), null)
  const p = profile(profileBody('x', { keys: [listed(['write'])], extra: stated }), T0)
  const deleted = viewFolder(FOLDER, [p, entry(asPhone, MAIN_KEY_PROOF_PATH, proofBody, T0), entry(asPhone, MAIN_KEY_PROOF_PATH, null, T0 + 1)], T0 + 1)
  assert.equal(await profileOf(deleted), null)
})

test("a proof copied to another folder names this folder's main key, not that one's: it shows nothing there", async () => {
  const otherFolder = folderIdOf(other.publicKey)
  const otherPhone = await accessKey(other.secret, PHONE)
  const p = profileEntry(other, profileBody('x', { keys: [listed(['write'], otherPhone)], extra: stated }), T0)
  const copied = entry({ folder: otherFolder, id: PHONE, key: otherPhone }, MAIN_KEY_PROOF_PATH, proofBody, T0)
  assert.equal(await profileOf(viewFolder(otherFolder, [p, copied], T0)), null)
})
