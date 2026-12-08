// The verification proof, end to end: keys/'s test person, a verifier's signature for them, a proof
// for their profile tutoring/tutor kept in its folder, a reader that takes the profile id and the label
// from the folder's profile entry, and every way a proof must fail.

import assert from 'node:assert/strict'
import { after, test } from 'node:test'
import { groth16 } from 'snarkjs'
import { base64urlnopad } from '@scure/base'
import { profileId } from '@foundationforest/keys'
import { entry } from '@foundationforest/hosts'
import { readFields, signPerson } from '../src/signature.ts'
import { SUBGROUP_ORDER, signNumber } from '../src/key.ts'
import { secretNumber, verificationInput } from '../src/verification.ts'
import { BN254_P } from '../src/proof.ts'
import { VERIFICATION_PATH, VERIFICATION_VERSION, checkVerificationProof, verificationProof } from '../src/index.ts'
import {
  LABEL, NAME, NO_WITNESS, OTHER_LABEL, OTHER_NAME, PROFILE_ID, PROFILE_NUMBER, SEED, SIGNATURE, THEIR_SEED, THEIR_SIGNATURE, T0, VERIFICATION,
  folderOf, otherVerifier, signFor, stopCurve, stranger, verifier,
} from './fixtures.ts'

after(stopCurve)

const made = await verificationProof({ seed: SEED, signature: SIGNATURE, label: LABEL, artifacts: VERIFICATION })
const tutor = await folderOf(SEED, LABEL)
const { shown } = await tutor.read(entry(tutor.writer, made.path, made.body, T0))
const good = { path: made.path, body: made.body, profileId: shown.profileId, label: shown.label }

/** The circuit's input for a signature, straight through snarkjs, past every check the library makes first. */
const inputOf = async (signature = SIGNATURE, seed = SEED, label = LABEL) => {
  const read = readFields(signature, true)
  return verificationInput(await secretNumber(seed), read, label, PROFILE_NUMBER).input
}
const prove = (input: Record<string, unknown>) => groth16.fullProve(input, VERIFICATION.wasm, VERIFICATION.zkey)

test("a verification proof kept in the profile's folder holds, with the profile id the folder states", async () => {
  assert.equal(made.path, `${VERIFICATION_PATH}/${verifier.key}`)
  assert.deepEqual(Object.keys(made.body).sort(), ['name', 'proof', 'version'])
  assert.equal(made.body.name, NAME)
  assert.equal(made.body.version, VERIFICATION_VERSION)
  assert.equal(shown.profileId, PROFILE_ID)
  assert.deepEqual(await checkVerificationProof(good), { key: verifier.key, name: NAME })
})

test('it fails for another proof secret: a signature for someone else, or someone else proving with mine', async () => {
  await assert.rejects(verificationProof({ seed: THEIR_SEED, signature: SIGNATURE, label: LABEL, artifacts: VERIFICATION }), /not for this proof secret/)
  await assert.rejects(verificationProof({ seed: SEED, signature: THEIR_SIGNATURE, label: LABEL, artifacts: VERIFICATION }), /not for this proof secret/)
  // Their own proof, for their own profile under the same label, shown for mine.
  const theirs = await verificationProof({ seed: THEIR_SEED, signature: THEIR_SIGNATURE, label: LABEL, artifacts: VERIFICATION })
  assert.equal(await checkVerificationProof({ ...good, body: theirs.body }), null)
  // Straight to the circuit: my signature with their secret, or their signature with mine: no witness.
  await assert.rejects(prove(await inputOf(SIGNATURE, THEIR_SEED)), NO_WITNESS)
  await assert.rejects(prove(await inputOf(THEIR_SIGNATURE, SEED)), NO_WITNESS)
})

test('it fails for another key, name, label or profile id', async () => {
  assert.equal(await checkVerificationProof({ ...good, path: `${VERIFICATION_PATH}/${otherVerifier.key}` }), null, 'another key')
  assert.equal(await checkVerificationProof({ ...good, body: { ...made.body, name: OTHER_NAME } }), null, 'another name')
  assert.equal(await checkVerificationProof({ ...good, label: OTHER_LABEL }), null, 'another label')
  assert.equal(await checkVerificationProof({ ...good, profileId: await profileId(SEED, OTHER_LABEL) }), null, 'another profile id')
  // Straight to the circuit: my signature, with another key, name, label or profile id.
  const input = await inputOf()
  await assert.rejects(prove({ ...input, keyX: otherVerifier.point[0], keyY: otherVerifier.point[1] }), NO_WITNESS)
  await assert.rejects(prove({ ...input, nameHash: readFields(signPerson(verifier, { name: OTHER_NAME, number: 1n, facts: 1n }), true).nameHash }), NO_WITNESS)
  await assert.rejects(prove({ ...input, labelHash: (await inputOf(SIGNATURE, SEED, OTHER_LABEL)).labelHash }), NO_WITNESS)
  await assert.rejects(prove({ ...input, proofNumber: PROFILE_NUMBER + 1n }), NO_WITNESS)
})

test("copied to another folder, it fails there, unless that folder states the same profile id and label", async () => {
  const student = await folderOf(SEED, OTHER_LABEL)
  const { shown: there } = await student.read(entry(student.writer, made.path, made.body, T0))
  assert.equal(there.label, OTHER_LABEL)
  assert.equal(await checkVerificationProof({ ...good, profileId: there.profileId, label: there.label }), null)
  // Someone else's folder under the same label: their profile id.
  const theirs = await folderOf(THEIR_SEED, LABEL)
  const { shown: theirShown } = await theirs.read(entry(theirs.writer, made.path, made.body, T0))
  assert.equal(await checkVerificationProof({ ...good, profileId: theirShown.profileId, label: theirShown.label }), null)
  // Their folder, stating my profile id and label: the proof holds there too. Nothing ties the
  // proof to a folder yet (README.md, Limits).
  const copy = await folderOf(THEIR_SEED, LABEL, PROFILE_ID)
  const { shown: copied } = await copy.read(entry(copy.writer, made.path, made.body, T0))
  assert.notEqual(copy.folder, tutor.folder)
  assert.deepEqual(await checkVerificationProof({ ...good, profileId: copied.profileId, label: copied.label }), { key: verifier.key, name: NAME })
})

test('a forged or changed signature gives no proof', async () => {
  // A stranger's key signs for me, and the signature claims the verifier's key.
  const forged = { ...(await signFor(SEED, stranger)), key: verifier.key }
  await assert.rejects(verificationProof({ seed: SEED, signature: forged, label: LABEL, artifacts: VERIFICATION }), /did not sign/)
  await assert.rejects(prove(await inputOf(forged)), NO_WITNESS)
  // The verifier's own signature, with S changed, or with the subgroup order added: no witness.
  const input = await inputOf()
  await assert.rejects(prove({ ...input, S: input.S! + 1n }), NO_WITNESS)
  await assert.rejects(prove({ ...input, S: input.S! + SUBGROUP_ORDER }), NO_WITNESS)
  await assert.rejects(prove({ ...input, R8x: input.R8x! + 1n }), NO_WITNESS)
  // Other facts than the ones signed: no witness.
  await assert.rejects(prove({ ...input, facts: input.facts! + 1n }), NO_WITNESS)
  // The verifier's own key, signing the number alone, without its name hash or the facts: no witness.
  const read = readFields(SIGNATURE, true)
  const bare = signNumber(verifier, read.number)
  await assert.rejects(prove({ ...input, R8x: bare.R8[0], R8y: bare.R8[1], S: bare.S }), NO_WITNESS)
  const { factList: _, ...listless } = SIGNATURE
  await assert.rejects(verificationProof({ seed: SEED, signature: { ...listless, facts: '1' }, label: LABEL, artifacts: VERIFICATION }), /did not sign/)
})

test('a version the reader does not know is its own answer, apart from a proof that does not hold', async () => {
  assert.deepEqual(await checkVerificationProof({ ...good, body: { ...made.body, version: '2' } }), { unknownVersion: '2' })
  // An unknown version is not checked, whatever the rest says.
  assert.deepEqual(await checkVerificationProof({ ...good, body: { version: 'next', proof: 'x' } }), { unknownVersion: 'next' })
  // A known version that does not hold is null.
  assert.equal(await checkVerificationProof({ ...good, label: OTHER_LABEL }), null)
  assert.equal(await checkVerificationProof({ ...good, body: { ...made.body, version: 1 } }), null, 'a version is text')
})

/** The proof with BN254's base field added to its first coordinate: the same point to snarkjs, in other bytes. */
const plusField = (proof: string) => {
  const bytes = base64urlnopad.decode(proof)
  let n = bytes.subarray(0, 32).reduce((v, b) => (v << 8n) | BigInt(b), 0n) + BN254_P
  for (let at = 31; at >= 0; at--, n >>= 8n) bytes[at] = Number(n & 0xffn)
  return base64urlnopad.encode(bytes)
}

test('the entry in any other spelling is refused', async () => {
  const proof = made.body.proof
  const flip = (proof[0] === 'A' ? 'B' : 'A') + proof.slice(1)
  for (const [what, changed] of [
    ['a path with the key in upper case', { path: made.path.toUpperCase().replace('PROOF/VERIFICATION', VERIFICATION_PATH) }],
    ['a path with a segment more', { path: `${made.path}/x` }],
    ['another kind of proof', { path: `proof/other` }],
    ['no name', { body: { version: VERIFICATION_VERSION, proof } }],
    ['a proof with padding', { body: { ...made.body, proof: proof + '=' } }],
    ['a proof in base64', { body: { ...made.body, proof: proof.replace(/-/g, '+').replace(/_/g, '/') } }],
    ['a proof a byte short', { body: { ...made.body, proof: proof.slice(0, -3) } }],
    ['a changed proof', { body: { ...made.body, proof: flip } }],
    ['a body that is not an object', { body: [made.body] }],
    ['a profile id in another spelling', { profileId: `1${PROFILE_ID}` }],
    ['a profile id that is not text', { profileId: PROFILE_NUMBER }],
    ['a proof with a coordinate plus the base field', { body: { ...made.body, proof: plusField(proof) } }],
    ['a label that is not text', { label: 7 }],
  ] as const) {
    assert.equal(await checkVerificationProof({ ...good, ...(changed as object) } as typeof good), null, what)
  }
  // A field the reader does not know is skipped.
  assert.deepEqual(await checkVerificationProof({ ...good, body: { ...made.body, note: 'hi' } }), { key: verifier.key, name: NAME })
})
