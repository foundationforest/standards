// The verification proof, end to end: keys/'s test person, a verifier's signature for them, a proof
// for their profile tutoring/tutor kept in its folder, a reader that takes the folder id from where it
// read the entry and the label from the folder's profile entry, a proof made for one reader at one
// time, and every way each must fail.

import assert from 'node:assert/strict'
import { after, test } from 'node:test'
import { groth16 } from 'snarkjs'
import { base64urlnopad } from '@scure/base'
import { profileId } from '@foundationforest/keys'
import { entry } from '@foundationforest/hosts'
import { readFields, signPerson } from '../src/signature.ts'
import { SUBGROUP_ORDER, signNumber } from '../src/key.ts'
import { secretNumber, verificationInput } from '../src/verification.ts'
import { BN254_P, holds } from '../src/proof.ts'
import { VERIFICATION_PROOF_KEY } from '../src/verification-key.ts'
import {
  VERIFICATION_PATH,
  VERIFICATION_VERSION,
  checkVerificationProof,
  checkVerificationProofFor,
  madeForOf,
  verificationProof,
  verificationProofFor,
  type VerificationProofBody,
} from '../src/index.ts'
import {
  LABEL, NAME, NO_WITNESS, OTHER_LABEL, OTHER_NAME, PROFILE_ID, PROFILE_NUMBER, SEED, SIGNATURE, THEIR_SEED, THEIR_SIGNATURE, T0, VERIFICATION,
  folderOf, otherVerifier, signFor, stopCurve, stranger, verifier,
} from './fixtures.ts'

after(stopCurve)

const made = await verificationProof({ seed: SEED, signature: SIGNATURE, label: LABEL, artifacts: VERIFICATION })
const tutor = await folderOf(SEED, LABEL)
const { shown } = await tutor.read(entry(tutor.writer, made.path, made.body, T0))
const good = { path: made.path, body: made.body, folder: shown.folder, label: shown.label }

/** Someone else's folder under the same label, and my own other profile's folder, stating this label. */
const theirs = await folderOf(THEIR_SEED, LABEL)
const mine = await folderOf(SEED, OTHER_LABEL, LABEL)

/** The circuit's input for a signature, straight through snarkjs, past every check the library makes first. */
const inputOf = async (signature = SIGNATURE, seed = SEED, label = LABEL, folder = tutor.folder) => {
  const read = readFields(signature, true)
  return verificationInput(await secretNumber(seed), read, label, PROFILE_NUMBER, madeForOf(folder)).input
}
const prove = (input: Record<string, unknown>) => groth16.fullProve(input, VERIFICATION.wasm, VERIFICATION.zkey)

test("a verification proof kept in the profile's folder holds there, and carries its profile id", async () => {
  assert.equal(made.path, `${VERIFICATION_PATH}/${verifier.key}`)
  assert.deepEqual(Object.keys(made.body).sort(), ['name', 'profileId', 'proof', 'version'])
  assert.equal(made.body.name, NAME)
  assert.equal(made.body.profileId, PROFILE_ID)
  assert.equal(made.body.version, VERIFICATION_VERSION)
  assert.equal(shown.folder, tutor.folder)
  assert.deepEqual(await checkVerificationProof(good), { key: verifier.key, name: NAME, profileId: PROFILE_ID })
})

test('copied to another folder, it fails there, whatever that folder states', async () => {
  // Someone else's folder under the same label, and my own other profile's folder stating this label.
  for (const [what, copy] of [['theirs', theirs], ['my other profile', mine]] as const) {
    const { shown: there } = await copy.read(entry(copy.writer, made.path, made.body, T0))
    assert.notEqual(there.folder, tutor.folder)
    assert.equal(there.label, LABEL)
    assert.equal(await checkVerificationProof({ ...good, folder: there.folder }), null, what)
  }
  // The proof itself: its public numbers with another folder's made for, or made for plus one, fail.
  const at = (folder: string) => checkVerificationProof({ ...good, folder })
  assert.equal(await at(theirs.folder), null)
  const { publicNumbers } = verificationInput(await secretNumber(SEED), readFields(SIGNATURE, true), LABEL, PROFILE_NUMBER, madeForOf(tutor.folder))
  assert.equal(await holds(VERIFICATION_PROOF_KEY, publicNumbers, made.body.proof), true)
  assert.equal(await holds(VERIFICATION_PROOF_KEY, [...publicNumbers.slice(0, 5), publicNumbers[5]! + 1n], made.body.proof), false)
})

test('it fails for another proof secret: a signature for someone else, or someone else proving with mine', async () => {
  await assert.rejects(verificationProof({ seed: THEIR_SEED, signature: SIGNATURE, label: LABEL, artifacts: VERIFICATION }), /not for this proof secret/)
  await assert.rejects(verificationProof({ seed: SEED, signature: THEIR_SIGNATURE, label: LABEL, artifacts: VERIFICATION }), /not for this proof secret/)
  // Their own proof, for their own profile under the same label, copied into my folder.
  const their = await verificationProof({ seed: THEIR_SEED, signature: THEIR_SIGNATURE, label: LABEL, artifacts: VERIFICATION })
  assert.equal(await checkVerificationProof({ ...good, body: their.body }), null)
  assert.equal(await checkVerificationProof({ ...good, body: { ...their.body, profileId: PROFILE_ID } }), null, 'and claiming my profile id')
  // Straight to the circuit: my signature with their secret, or their signature with mine: no witness.
  await assert.rejects(prove(await inputOf(SIGNATURE, THEIR_SEED)), NO_WITNESS)
  await assert.rejects(prove(await inputOf(THEIR_SIGNATURE, SEED)), NO_WITNESS)
})

test('it fails for another key, name, label or profile id', async () => {
  assert.equal(await checkVerificationProof({ ...good, path: `${VERIFICATION_PATH}/${otherVerifier.key}` }), null, 'another key')
  assert.equal(await checkVerificationProof({ ...good, body: { ...made.body, name: OTHER_NAME } }), null, 'another name')
  assert.equal(await checkVerificationProof({ ...good, label: OTHER_LABEL }), null, 'another label')
  assert.equal(await checkVerificationProof({ ...good, body: { ...made.body, profileId: await profileId(SEED, OTHER_LABEL) } }), null, 'another profile id')
  // Straight to the circuit: my signature, with another key, name, label or profile id.
  const input = await inputOf()
  await assert.rejects(prove({ ...input, keyX: otherVerifier.point[0], keyY: otherVerifier.point[1] }), NO_WITNESS)
  await assert.rejects(prove({ ...input, nameHash: readFields(signPerson(verifier, { name: OTHER_NAME, number: 1n, facts: 1n }), true).nameHash }), NO_WITNESS)
  await assert.rejects(prove({ ...input, labelHash: (await inputOf(SIGNATURE, SEED, OTHER_LABEL)).labelHash }), NO_WITNESS)
  await assert.rejects(prove({ ...input, proofNumber: PROFILE_NUMBER + 1n }), NO_WITNESS)
})

test('the circuit takes any made for: whoever holds the proof secret can name any folder', async () => {
  // README.md, Limits. The library names the one the seed gives for the label, where `made` holds.
  const { publicSignals } = await prove(await inputOf(SIGNATURE, SEED, LABEL, theirs.folder))
  assert.equal(publicSignals[5], String(madeForOf(theirs.folder)))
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
  assert.deepEqual(await checkVerificationProof({ ...good, body: { ...made.body, version: '1' } }), { unknownVersion: '1' })
  // An unknown version is not checked, whatever the rest says.
  assert.deepEqual(await checkVerificationProof({ ...good, body: { version: 'next', proof: 'x' } }), { unknownVersion: 'next' })
  // A known version that does not hold is null.
  assert.equal(await checkVerificationProof({ ...good, label: OTHER_LABEL }), null)
  assert.equal(await checkVerificationProof({ ...good, body: { ...made.body, version: 2 } }), null, 'a version is text')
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
    ['no name', { body: { version: VERIFICATION_VERSION, profileId: PROFILE_ID, proof } }],
    ['no profile id', { body: { name: NAME, version: VERIFICATION_VERSION, proof } }],
    ['a profile id in another spelling', { body: { ...made.body, profileId: `1${PROFILE_ID}` } }],
    ['a profile id that is not text', { body: { ...made.body, profileId: PROFILE_NUMBER } }],
    ['a proof with padding', { body: { ...made.body, proof: proof + '=' } }],
    ['a proof in base64', { body: { ...made.body, proof: proof.replace(/-/g, '+').replace(/_/g, '/') } }],
    ['a proof a byte short', { body: { ...made.body, proof: proof.slice(0, -3) } }],
    ['a changed proof', { body: { ...made.body, proof: flip } }],
    ['a body that is not an object', { body: [made.body] }],
    ['a folder id in another spelling', { folder: `1${tutor.folder}` }],
    ['a folder id that is not one', { folder: PROFILE_NUMBER }],
    ['a proof with a coordinate plus the base field', { body: { ...made.body, proof: plusField(proof) } }],
    ['a label that is not text', { label: 7 }],
  ] as const) {
    assert.equal(await checkVerificationProof({ ...good, ...(changed as object) } as typeof good), null, what)
  }
  // A field the reader does not know is skipped.
  assert.deepEqual(await checkVerificationProof({ ...good, body: { ...made.body, note: 'hi' } }), { key: verifier.key, name: NAME, profileId: PROFILE_ID })
})

// Made for one reader at one time.

const READER = 'the reader, as it knows itself'
const tap = await verificationProofFor({ seed: SEED, signature: SIGNATURE, label: LABEL, time: T0, to: READER, artifacts: VERIFICATION })
const tapped = tap.verificationProof
const goodFor = { body: tap, folder: tutor.folder, label: LABEL, to: READER, oldest: T0 - 60_000 }
const tapWith = (changed: Partial<VerificationProofBody['verificationProof']>): VerificationProofBody => ({ verificationProof: { ...tapped, ...changed } })

test('made for one reader at one time, it holds for that reader, from its folder, at its time', async () => {
  assert.deepEqual(Object.keys(tap), ['verificationProof'])
  assert.deepEqual(Object.keys(tapped).sort(), ['key', 'name', 'profileId', 'proof', 'time', 'to', 'version'])
  assert.equal(tapped.key, verifier.key)
  assert.equal(tapped.profileId, PROFILE_ID)
  assert.equal(tapped.version, VERIFICATION_VERSION)
  assert.deepEqual(await checkVerificationProofFor(goodFor), tapped)
  // A field the reader does not know is skipped, and not given back.
  assert.deepEqual(await checkVerificationProofFor({ ...goodFor, body: { verificationProof: { ...tapped, note: 'hi' }, text: 'and a message' } }), tapped)
})

test('it fails for another reader, from another folder, or outside its time', async () => {
  assert.equal(await checkVerificationProofFor({ ...goodFor, to: 'someone else' }), null, 'another reader')
  assert.equal(await checkVerificationProofFor({ ...goodFor, to: 'someone else', body: tapWith({ to: 'someone else' }) }), null, 'made for this reader, said to be for another')
  assert.equal(await checkVerificationProofFor({ ...goodFor, folder: theirs.folder }), null, "passed on from someone else's folder")
  assert.equal(await checkVerificationProofFor({ ...goodFor, folder: mine.folder }), null, 'from my other profile')
  assert.equal(await checkVerificationProofFor({ ...goodFor, oldest: T0 + 1 }), null, 'older than the reader accepts')
  assert.equal(await checkVerificationProofFor({ ...goodFor, body: tapWith({ time: T0 + 1 }) }), null, 'another time')
  assert.equal(await checkVerificationProofFor({ ...goodFor, body: tapWith({ profileId: await profileId(SEED, OTHER_LABEL) }) }), null, 'another profile id')
  assert.equal(await checkVerificationProofFor({ ...goodFor, label: OTHER_LABEL }), null, 'another label')
  // Someone else's, made for this reader at this time, shown from my folder.
  const their = await verificationProofFor({ seed: THEIR_SEED, signature: THEIR_SIGNATURE, label: LABEL, time: T0, to: READER, artifacts: VERIFICATION })
  assert.deepEqual(await checkVerificationProofFor({ ...goodFor, folder: theirs.folder, body: their }), their.verificationProof, 'from their own folder')
  assert.equal(await checkVerificationProofFor({ ...goodFor, body: their }), null, 'from mine')
})

test('one made for a reader is not an entry, and an entry is not one made for a reader', async () => {
  assert.equal(await checkVerificationProof({ ...good, body: { name: NAME, profileId: PROFILE_ID, version: VERIFICATION_VERSION, proof: tapped.proof } }), null)
  assert.equal(await checkVerificationProofFor({ ...goodFor, body: tapWith({ proof: made.body.proof }) }), null)
})

test('made for a reader, in any other spelling, or with a version the reader does not know', async () => {
  for (const [what, body] of [
    ['no verificationProof', tapped],
    ['a key in upper case', tapWith({ key: tapped.key.toUpperCase() })],
    ['a time in seconds as text', tapWith({ time: String(T0 / 1000) as unknown as number })],
    ['a time with a fraction', tapWith({ time: T0 + 0.5 })],
    ['a profile id in another spelling', tapWith({ profileId: `1${PROFILE_ID}` })],
    ['a proof with padding', tapWith({ proof: tapped.proof + '=' })],
    ['a version that is not text', tapWith({ version: 2 as unknown as string })],
  ] as const) {
    assert.equal(await checkVerificationProofFor({ ...goodFor, body }), null, what)
  }
  assert.equal(await checkVerificationProofFor({ ...goodFor, folder: `1${tutor.folder}` }), null, 'a folder id in another spelling')
  assert.deepEqual(await checkVerificationProofFor({ ...goodFor, body: tapWith({ version: '1' }) }), { unknownVersion: '1' })
  await assert.rejects(verificationProofFor({ seed: SEED, signature: SIGNATURE, label: LABEL, time: -1, to: READER, artifacts: VERIFICATION }), /whole milliseconds/)
  await assert.rejects(verificationProofFor({ seed: SEED, signature: SIGNATURE, label: LABEL, time: T0, to: '\ud800', artifacts: VERIFICATION }), /text/)
})
