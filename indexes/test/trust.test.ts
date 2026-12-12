// The trust proof, end to end: keys/'s test person, a trust list holding their People profile's
// numbers and someone else's, a proof copying theirs onto their profile tutoring/tutor, kept in its
// folder, a reader that takes the folder id from where it read the entry and the label from the
// folder's profile entry, and every way it must fail, through the library and at the circuit.

import assert from 'node:assert/strict'
import { after, test } from 'node:test'
import { groth16 } from 'snarkjs'
import { profileId, profileIdNumber } from '@foundationforest/keys'
import { entry } from '@foundationforest/hosts'
import { madeForOf } from '@foundationforest/verifiers'
import { holds } from '../src/proof.ts'
import { hashNumber, secretNumber } from '../src/secret.ts'
import { TRUST_PROOF_KEY } from '../src/trust-key.ts'
import { trustInput } from '../src/trust.ts'
import { TRUST_PATH, TRUST_VERSION, type Trust, type TrustBody, checkTrustProof, readList, trustProof } from '../src/index.ts'
import {
  DAYS, LABEL, MY_TRUST, NO_WITNESS, OTHER_LABEL, PEOPLE, PROFILE_ID, REPORTS_LIST, SEED, THEIR_PROFILE_ID, THEIR_SEED, THEIR_TRUST, TRUST, TRUST_LINES, TRUST_LIST, T0,
  folderOf, index, otherIndex, stopCurve, trustBytes,
} from './fixtures.ts'

after(stopCurve)

const made = await trustProof({ seed: SEED, list: TRUST_LIST, from: PEOPLE, label: LABEL, artifacts: TRUST })
const tutor = await folderOf(SEED, LABEL)
const { shown } = await tutor.read(entry(tutor.writer, made.path, made.body, T0))
const good = { path: made.path, body: made.body, folder: shown.folder, label: shown.label, profileId: PROFILE_ID }
const expected = { key: index.key, from: PEOPLE, numbers: MY_TRUST, time: T0, days: DAYS }

const theirs = await folderOf(THEIR_SEED, LABEL)
const mine = await folderOf(SEED, OTHER_LABEL, LABEL)

const SECRET = await secretNumber(SEED)
/** The circuit's input, straight through snarkjs, past every check the library makes first. */
const inputOf = (secret = SECRET, from = PEOPLE, label = LABEL) => trustInput(secret, TRUST_LIST, { from, label, profileId: profileIdNumber(PROFILE_ID), madeFor: madeForOf(tutor.folder) })
const prove = (input: Record<string, unknown>) => groth16.fullProve(input, TRUST.wasm, TRUST.zkey)
const withBody = (changed: Partial<Record<keyof TrustBody, unknown>>) => ({ ...made.body, ...changed }) as TrustBody

test("a trust proof kept in the profile's folder holds there, copying the People profile's numbers", async () => {
  assert.equal(made.path, `${TRUST_PATH}/${index.key}`)
  assert.deepEqual(Object.keys(made.body).sort(), ['from', 'numbers', 'proof', 'signing', 'version'])
  assert.equal(made.body.version, TRUST_VERSION)
  assert.equal(made.body.from, PEOPLE)
  assert.deepEqual(made.body.numbers, MY_TRUST)
  assert.equal(made.body.signing, TRUST_LIST.signing)
  assert.deepEqual(await checkTrustProof(good), expected)
})

test('it holds only for the profile id the reader got from a verification proof, and carries none of its own', async () => {
  for (const [what, id] of [
    ['their profile id', THEIR_PROFILE_ID],
    ['my profile id under another label', await profileId(SEED, OTHER_LABEL)],
    ['the profile id of the People profile the numbers come from', await profileId(SEED, PEOPLE)],
    ['the profile id in another spelling', `1${PROFILE_ID}`],
    ['no profile id', undefined],
  ] as const) {
    assert.equal(await checkTrustProof({ ...good, profileId: id as string }), null, what)
  }
  // A profile id in the body is a field the reader does not know: skipped, whatever it says.
  assert.deepEqual(await checkTrustProof({ ...good, body: { ...made.body, profileId: THEIR_PROFILE_ID } }), expected)
})

test('copied to another folder, it fails there, whatever that folder states', async () => {
  for (const [what, copy] of [['theirs', theirs], ['my other profile', mine]] as const) {
    const { shown: there } = await copy.read(entry(copy.writer, made.path, made.body, T0))
    assert.equal(there.label, LABEL)
    assert.equal(await checkTrustProof({ ...good, folder: there.folder }), null, what)
  }
  const { publicNumbers } = inputOf()
  assert.equal(await holds(TRUST_PROOF_KEY, publicNumbers, made.body.proof), true)
  assert.equal(await holds(TRUST_PROOF_KEY, [...publicNumbers.slice(0, 7), publicNumbers[7]! + 1n], made.body.proof), false)
})

test("it copies only the person's own line: not someone else's, nor changed numbers", async () => {
  // At the circuit: their People line, numbers and path, under my secret: no witness.
  const theirLine = TRUST_LIST.lookup(profileIdNumber(await profileId(THEIR_SEED, PEOPLE)))
  assert.deepEqual(theirLine.leaf.numbers, THEIR_TRUST)
  const { input } = inputOf()
  await assert.rejects(prove({ ...input, numbers: theirLine.leaf.numbers, next: theirLine.leaf.next, pathIndex: theirLine.index, pathSiblings: theirLine.siblings }), NO_WITNESS)
  // My line with other numbers: no witness; and a changed number fails the check.
  await assert.rejects(prove({ ...input, numbers: [MY_TRUST[0]! + 1, MY_TRUST[1], MY_TRUST[2]] }), NO_WITNESS)
  assert.equal(await checkTrustProof({ ...good, body: withBody({ numbers: THEIR_TRUST }) }), null)
  assert.equal(await checkTrustProof({ ...good, body: withBody({ numbers: [MY_TRUST[0]! + 1, MY_TRUST[1], MY_TRUST[2]] }) }), null)
  // Their proof secret, shown on my profile id: no witness.
  await assert.rejects(prove(inputOf(await secretNumber(THEIR_SEED)).input), NO_WITNESS)
  // Their own proof, onto their own tutoring/tutor profile: in their folder, for their profile id,
  // it holds; in my folder, for either profile id, it fails.
  const their = await trustProof({ seed: THEIR_SEED, list: TRUST_LIST, from: PEOPLE, label: LABEL, artifacts: TRUST })
  assert.deepEqual(((await checkTrustProof({ ...good, folder: theirs.folder, body: their.body, profileId: THEIR_PROFILE_ID })) as Trust | null)?.numbers, THEIR_TRUST)
  assert.equal(await checkTrustProof({ ...good, body: their.body }), null)
  assert.equal(await checkTrustProof({ ...good, body: their.body, profileId: THEIR_PROFILE_ID }), null)
})

test('it never lands on the profile its numbers come from', async () => {
  await assert.rejects(trustProof({ seed: SEED, list: TRUST_LIST, from: PEOPLE, label: PEOPLE, artifacts: TRUST }), /another profile/)
  // At the circuit: copied from People and shown on People, with that profile's own id: no witness.
  const people = await profileId(SEED, PEOPLE)
  const same = trustInput(SECRET, TRUST_LIST, { from: PEOPLE, label: PEOPLE, profileId: profileIdNumber(people), madeFor: madeForOf((await folderOf(SEED, PEOPLE)).folder) })
  await assert.rejects(prove(same.input), NO_WITNESS)
  // And a reader refuses one whose label is the folder's own.
  const peopleFolder = await folderOf(SEED, PEOPLE)
  assert.equal(await checkTrustProof({ ...good, folder: peopleFolder.folder, label: PEOPLE, profileId: people }), null)
  // Named from another label than the one copied: it fails.
  assert.equal(await checkTrustProof({ ...good, body: withBody({ from: OTHER_LABEL }) }), null)
})

test('it holds only on a list the index key its path names has signed', async () => {
  const otherList = readList(trustBytes(TRUST_LINES, otherIndex), otherIndex.key)
  const other = await trustProof({ seed: SEED, list: otherList, from: PEOPLE, label: LABEL, artifacts: TRUST })
  assert.deepEqual(await checkTrustProof({ ...good, path: other.path, body: other.body }), { ...expected, key: otherIndex.key })
  assert.equal(await checkTrustProof({ ...good, path: made.path, body: other.body }), null)
  assert.equal(await checkTrustProof({ ...good, path: other.path, body: made.body }), null)
  // The same index's newer list, where my numbers changed: the proof does not hold on its root.
  const newer = readList(trustBytes([{ ...TRUST_LINES[0]!, numbers: [81, 3, 12] }, TRUST_LINES[1]!], index, T0 + 1), index.key)
  assert.equal(await checkTrustProof({ ...good, body: withBody({ signing: newer.signing }) }), null)
  assert.equal(await checkTrustProof({ ...good, body: withBody({ signing: REPORTS_LIST.signing }) }), null)
})

test('a proof speaks of its list: it holds on any signing of that same list', async () => {
  // The same lines, signed again later and signed by another index key: the same root.
  const later = readList(trustBytes(TRUST_LINES, index, T0 + 1), index.key)
  const elsewhere = readList(trustBytes(TRUST_LINES, otherIndex), otherIndex.key)
  assert.equal(later.root, TRUST_LIST.root)
  assert.deepEqual(await checkTrustProof({ ...good, body: withBody({ signing: later.signing }) }), { ...expected, time: T0 + 1 })
  assert.deepEqual(await checkTrustProof({ ...good, path: `${TRUST_PATH}/${otherIndex.key}`, body: withBody({ signing: elsewhere.signing }) }), { ...expected, key: otherIndex.key })
})

test('it is made only on a trust list, for a profile the list holds', async () => {
  await assert.rejects(trustProof({ seed: SEED, list: REPORTS_LIST, from: PEOPLE, label: LABEL, artifacts: TRUST }), /trust list/)
  await assert.rejects(trustProof({ seed: SEED, list: TRUST_LIST, from: OTHER_LABEL, label: LABEL, artifacts: TRUST }), /does not hold/)
  // At the circuit, an unlisted profile has no line of its own: the leaf below it is another's.
  await assert.rejects(prove(inputOf(SECRET, OTHER_LABEL).input), NO_WITNESS)
})

test('a root of 0 has no witness', async () => {
  await assert.rejects(prove({ ...inputOf().input, root: 0n }), NO_WITNESS)
})

test('a version the reader does not know is its own answer, apart from a proof that does not hold', async () => {
  assert.deepEqual(await checkTrustProof({ ...good, body: withBody({ version: '2' }) }), { unknownVersion: '2' })
  assert.deepEqual(await checkTrustProof({ ...good, body: { version: 'next' } }), { unknownVersion: 'next' })
  assert.equal(await checkTrustProof({ ...good, label: OTHER_LABEL }), null)
  // The path's key, the folder, the label and the profile id are looked at first: any of them in
  // another spelling, and the answer is null, whatever the version.
  for (const changed of [{ path: `${TRUST_PATH}/${index.key.toUpperCase()}` }, { folder: `1${tutor.folder}` }, { label: 7 }, { profileId: `1${PROFILE_ID}` }]) {
    assert.equal(await checkTrustProof({ ...good, ...changed, body: { version: '2' } } as typeof good), null, Object.keys(changed)[0])
  }
})

test('the entry in any other spelling is refused, and a field the reader does not know is skipped', async () => {
  for (const [what, changed] of [
    ['a path with the key in upper case', { path: `${TRUST_PATH}/${index.key.toUpperCase()}` }],
    ['the reports path', { path: `proof/reports/${index.key}` }],
    ['no from', { body: withBody({ from: undefined }) }],
    ['a from that is not text', { body: withBody({ from: 7 }) }],
    ['two numbers', { body: withBody({ numbers: MY_TRUST.slice(0, 2) }) }],
    ['four numbers', { body: withBody({ numbers: [...MY_TRUST, 0] }) }],
    ['a number of 2^32', { body: withBody({ numbers: [2 ** 32, 3, 12] }) }],
    ['a number as text', { body: withBody({ numbers: ['80', 3, 12] }) }],
    ['a number with a fraction', { body: withBody({ numbers: [80.5, 3, 12] }) }],
    ['a proof with padding', { body: withBody({ proof: made.body.proof + '=' }) }],
    ['no signing', { body: withBody({ signing: undefined }) }],
    ['a folder id in another spelling', { folder: `1${tutor.folder}` }],
  ] as const) {
    assert.equal(await checkTrustProof({ ...good, ...(changed as object) } as typeof good), null, what)
  }
  assert.deepEqual(await checkTrustProof({ ...good, body: withBody({ note: 'hi' } as never) }), expected)
  assert.equal(hashNumber(`forest/profile/${PEOPLE}`), inputOf().publicNumbers[3])
})
