// The reports proof, end to end: keys/'s test person, a reports list holding lines for them and for
// someone else, a proof for their profile tutoring/tutor kept in its folder, a reader that takes the
// folder id from where it read the entry and the label from the folder's profile entry, and every
// way it must fail, through the library and at the circuit.

import assert from 'node:assert/strict'
import { after, test } from 'node:test'
import { groth16 } from 'snarkjs'
import { base58, base64urlnopad } from '@scure/base'
import { profileId, profileIdNumber } from '@foundationforest/keys'
import { entry } from '@foundationforest/hosts'
import { madeForOf } from '@foundationforest/verifiers'
import { poseidon2 } from 'poseidon-lite/poseidon2'
import { poseidon4 } from 'poseidon-lite/poseidon4'
import { END } from '../src/list.ts'
import { BN254_P, holds, prove as proveFor } from '../src/proof.ts'
import { REPORTS_PROOF_KEY } from '../src/reports-key.ts'
import { labelsNumber, reportsInput, slicesOf } from '../src/reports.ts'
import { hashNumber, secretNumber } from '../src/secret.ts'
import { REPORTS_PATH, REPORTS_SLOTS, REPORTS_VERSION, type Reports, type ReportsBody, checkReportsProof, readList, reportsProof } from '../src/index.ts'
import {
  DAYS, LABEL, LABELS, MINE, MY_TOTAL, NO_WITNESS, OTHER_LABEL, PROFILE_ID, REPORTS, REPORTS_LIST, REPORT_LINES, SEED, THEIR_SEED, TRUST_LIST, T0,
  folderOf, index, otherIndex, reportsBytes, stopCurve,
} from './fixtures.ts'

after(stopCurve)

const made = await reportsProof({ seed: SEED, list: REPORTS_LIST, label: LABEL, artifacts: REPORTS })
const tutor = await folderOf(SEED, LABEL)
const { shown } = await tutor.read(entry(tutor.writer, made.path, made.body, T0))
const good = { path: made.path, body: made.body, folder: shown.folder, label: shown.label }
const expected = { key: index.key, profileId: PROFILE_ID, total: MY_TOTAL, labels: LABELS, time: T0, days: DAYS }

/** Someone else's folder under the same label, and my own other profile's folder, stating this label. */
const theirs = await folderOf(THEIR_SEED, LABEL)
const mine = await folderOf(SEED, OTHER_LABEL, LABEL)

const SECRET = await secretNumber(SEED)
const THEIR_SECRET = await secretNumber(THEIR_SEED)
const SLICES = slicesOf(LABELS)
/** The circuit's input for one slice, straight through snarkjs, past every check the library makes first. */
const inputOf = (slice = SLICES[0]!, secret = SECRET, list = REPORTS_LIST) =>
  reportsInput(secret, list, { slice, label: LABEL, profileId: profileIdNumber(PROFILE_ID), madeFor: madeForOf(tutor.folder) })
const prove = (input: Record<string, unknown>) => groth16.fullProve(input, REPORTS.wasm, REPORTS.zkey)
const withSlices = (slices: unknown): ReportsBody => ({ ...made.body, slices: slices as ReportsBody['slices'] })
/** A slot's leaf and path, as the list answers for a profile id. */
const leafOf = (id: bigint, list = REPORTS_LIST) => {
  const found = list.lookup(id)
  return { number: found.leaf.number, next: found.leaf.next, reports: found.leaf.numbers[0], index: found.index, siblings: found.siblings }
}
/** An input with one slot's leaf and path replaced. */
const withLeaf = (input: Record<string, unknown>, slot: number, leaf: ReturnType<typeof leafOf>) => {
  const set = <T,>(name: string, value: T) => (input[name] as T[]).map((v, i) => (i === slot ? value : v))
  return {
    ...input,
    leafNumbers: set('leafNumbers', leaf.number),
    leafNexts: set('leafNexts', leaf.next),
    leafReports: set('leafReports', leaf.reports),
    pathIndices: set('pathIndices', leaf.index),
    pathSiblings: set('pathSiblings', leaf.siblings),
  }
}

test("a reports proof kept in the profile's folder holds there: one slice for every four labels, in order", async () => {
  assert.equal(REPORTS_SLOTS, 4)
  assert.equal(made.path, `${REPORTS_PATH}/${index.key}`)
  assert.deepEqual(Object.keys(made.body).sort(), ['profileId', 'signing', 'slices', 'version'])
  assert.equal(made.body.version, REPORTS_VERSION)
  assert.equal(made.body.profileId, PROFILE_ID)
  assert.equal(made.body.signing, REPORTS_LIST.signing)
  assert.deepEqual(SLICES, [LABELS.slice(0, 4), LABELS.slice(4)])
  assert.deepEqual(made.body.slices.map((s) => s.total), [MINE[LABEL] + MINE[OTHER_LABEL], MINE['rooms/guest']])
  assert.deepEqual(await checkReportsProof(good), expected)
  // A profile id above 2^252 is among the ones counted.
  const counted = await Promise.all(Object.keys(MINE).map(async (label) => profileIdNumber(await profileId(SEED, label))))
  assert.ok(counted.some((n) => n >= END))
})

test('copied to another folder, it fails there, whatever that folder states', async () => {
  for (const [what, copy] of [['theirs', theirs], ['my other profile', mine]] as const) {
    const { shown: there } = await copy.read(entry(copy.writer, made.path, made.body, T0))
    assert.equal(there.label, LABEL)
    assert.equal(await checkReportsProof({ ...good, folder: there.folder }), null, what)
  }
  const { publicNumbers } = inputOf()
  assert.equal(await holds(REPORTS_PROOF_KEY, publicNumbers, made.body.slices[0]!.proof), true)
  assert.equal(await holds(REPORTS_PROOF_KEY, [...publicNumbers.slice(0, 5), publicNumbers[5]! + 1n], made.body.slices[0]!.proof), false)
})

test("it counts no profile that is not the person's", async () => {
  // At the circuit: my slice with the tutoring/tutor slot given their tutoring/tutor line, 7 reports.
  const theirLine = leafOf(profileIdNumber(await profileId(THEIR_SEED, LABEL)))
  assert.equal(theirLine.reports, 7)
  await assert.rejects(prove(withLeaf(inputOf().input, 1, theirLine)), NO_WITNESS)
  // Or any line of mine under another label.
  await assert.rejects(prove(withLeaf(inputOf().input, 1, leafOf(profileIdNumber(await profileId(SEED, OTHER_LABEL))))), NO_WITNESS)
  // Their proof secret, shown on my profile id: no witness.
  await assert.rejects(prove(inputOf(SLICES[0], THEIR_SECRET).input), NO_WITNESS)
  // Their own proof, for their own profile under the same label, copied into my folder: it fails.
  const their = await reportsProof({ seed: THEIR_SEED, list: REPORTS_LIST, label: LABEL, artifacts: REPORTS })
  // In their own folder it holds, with their 7; their 3 under cars/driver, a label the signing does
  // not name, are not counted.
  assert.equal(((await checkReportsProof({ ...good, folder: theirs.folder, body: their.body })) as Reports | null)?.total, 7)
  assert.equal(await checkReportsProof({ ...good, body: their.body }), null)
  assert.equal(await checkReportsProof({ ...good, body: { ...their.body, profileId: PROFILE_ID } }), null)
})

test('it cannot show a listed profile as unlisted, nor count a line twice', async () => {
  const myNumber = REPORTS_LIST.lookup(profileIdNumber(await profileId(SEED, LABEL))).leaf.number
  // The line just below mine shows a gap only where there is one.
  await assert.rejects(prove(withLeaf(inputOf().input, 1, leafOf(myNumber - 1n))), NO_WITNESS)
  // The first leaf, number 0, for a listed slot: its next is not above my number.
  await assert.rejects(prove(withLeaf(inputOf().input, 1, leafOf(0n))), NO_WITNESS)
  // A changed total, or one moved between slices, fails.
  const [one, two] = made.body.slices
  assert.equal(await checkReportsProof({ ...good, body: withSlices([{ ...one, total: one!.total - 1 }, two]) }), null)
  assert.equal(await checkReportsProof({ ...good, body: withSlices([{ ...one, total: one!.total + 1 }, { ...two, total: two!.total - 1 }]) }), null)
})

test('it skips no label: every slice, in order, each for its own labels', async () => {
  const [one, two] = made.body.slices
  assert.equal(await checkReportsProof({ ...good, body: withSlices([one]) }), null, 'a slice missing')
  assert.equal(await checkReportsProof({ ...good, body: withSlices([two, one]) }), null, 'slices swapped')
  assert.equal(await checkReportsProof({ ...good, body: withSlices([one, two, two]) }), null, 'a slice more')
  // A slice proven for the second slice's labels with rooms/guest left out: it holds for those
  // labels, and fails in the place of the slice the signing names.
  const skipping = inputOf(['jobs/worker'])
  const proof = await proveFor(skipping.input, skipping.publicNumbers, REPORTS)
  assert.equal(skipping.total, 0)
  assert.equal(await holds(REPORTS_PROOF_KEY, skipping.publicNumbers, proof), true)
  assert.equal(await checkReportsProof({ ...good, body: withSlices([one, { total: 0, proof }]) }), null)
  // At the circuit: the right labels number, with a slot walking another label: no witness.
  const { input } = inputOf()
  const swapped = [...(input.slotLabels as bigint[])]
  swapped[1] = hashNumber(`forest/profile/${OTHER_LABEL}`)
  await assert.rejects(prove({ ...input, slotLabels: swapped }), NO_WITNESS)
  assert.equal(labelsNumber(SLICES[1]!), poseidon4([...SLICES[1]!.map((l) => hashNumber(`forest/profile/${l}`)), 0n, 0n]))
})

test('a blank slot counts 0, even where the list holds a line for the profile id it looks up', async () => {
  // The profile id a blank slot looks up: Poseidon(secret, 0). An index that lists it gains nothing.
  const blankId = poseidon2([SECRET, 0n])
  const spelled = base58.encode(Uint8Array.from({ length: 32 }, (_, i) => Number((blankId >> BigInt(8 * (31 - i))) & 0xffn)))
  const list = readList(reportsBytes([...REPORT_LINES, { profileId: spelled, numbers: [9] }]), index.key)
  assert.equal(list.lookup(blankId).listed, true)
  const { input, publicNumbers, total } = inputOf(SLICES[1], SECRET, list)
  assert.equal(total, MINE['rooms/guest'])
  const { publicSignals } = await prove(input)
  assert.equal(publicSignals[0], String(MINE['rooms/guest']))
  assert.deepEqual(publicSignals.map(BigInt), publicNumbers)
})

test("it holds only on its own index's signing, under the key its path names", async () => {
  // A proof made on another index's list holds under that index's key, and under no other.
  const otherList = readList(reportsBytes(REPORT_LINES, otherIndex), otherIndex.key)
  const other = await reportsProof({ seed: SEED, list: otherList, label: LABEL, artifacts: REPORTS })
  assert.deepEqual(await checkReportsProof({ ...good, path: other.path, body: other.body }), { ...expected, key: otherIndex.key })
  assert.equal(await checkReportsProof({ ...good, path: made.path, body: other.body }), null)
  assert.equal(await checkReportsProof({ ...good, path: other.path, body: made.body }), null)
  // The same index's newer signing, of another list: the proof does not hold on its root.
  const newer = readList(reportsBytes(REPORT_LINES.map((l) => ({ ...l, numbers: [l.numbers[0]! + 1] })), index, LABELS, T0 + 1), index.key)
  assert.equal(await checkReportsProof({ ...good, body: { ...made.body, signing: newer.signing } }), null)
  // A signing that names other labels: the slices no longer follow it.
  const fewer = readList(reportsBytes(REPORT_LINES, index, LABELS.slice(0, 4)), index.key)
  assert.equal(await checkReportsProof({ ...good, body: { ...made.body, signing: fewer.signing } }), null)
  // A trust list's signing, by the same key.
  assert.equal(await checkReportsProof({ ...good, body: { ...made.body, signing: TRUST_LIST.signing } }), null)
})

test('a root of 0 has no witness', async () => {
  const { input } = inputOf()
  await assert.rejects(prove({ ...input, root: 0n }), NO_WITNESS)
})

test('a version the reader does not know is its own answer, apart from a proof that does not hold', async () => {
  assert.deepEqual(await checkReportsProof({ ...good, body: { ...made.body, version: '2' } }), { unknownVersion: '2' })
  assert.deepEqual(await checkReportsProof({ ...good, body: { version: 'next' } }), { unknownVersion: 'next' })
  assert.equal(await checkReportsProof({ ...good, label: OTHER_LABEL }), null)
  assert.equal(await checkReportsProof({ ...good, body: { ...made.body, version: 1 } }), null, 'a version is text')
})

/** The proof with BN254's base field added to its first coordinate: the same point to snarkjs, in other bytes. */
const plusField = (proof: string) => {
  const bytes = base64urlnopad.decode(proof)
  let n = bytes.subarray(0, 32).reduce((v, b) => (v << 8n) | BigInt(b), 0n) + BN254_P
  for (let at = 31; at >= 0; at--, n >>= 8n) bytes[at] = Number(n & 0xffn)
  return base64urlnopad.encode(bytes)
}

test('the entry in any other spelling is refused, and a field the reader does not know is skipped', async () => {
  const [one, two] = made.body.slices
  const proof = one!.proof
  for (const [what, changed] of [
    ['a path with the key in upper case', { path: `${REPORTS_PATH}/${index.key.toUpperCase()}` }],
    ['a path with a segment more', { path: `${made.path}/x` }],
    ['the trust path', { path: `proof/trust/${index.key}` }],
    ['no signing', { body: { ...made.body, signing: undefined } }],
    ['a signing a byte short', { body: { ...made.body, signing: made.body.signing.slice(0, -2) } }],
    ['a signing with padding', { body: { ...made.body, signing: made.body.signing + '=' } }],
    ['no profile id', { body: { ...made.body, profileId: undefined } }],
    ['a profile id in another spelling', { body: { ...made.body, profileId: `1${PROFILE_ID}` } }],
    ['slices not an array', { body: withSlices(one) }],
    ['a slice not an object', { body: withSlices([proof, two]) }],
    ['a total as text', { body: withSlices([{ ...one, total: String(one!.total) }, two]) }],
    ['a total below 0', { body: withSlices([one, { ...two, total: -1 }]) }],
    ['a total with a fraction', { body: withSlices([{ ...one, total: one!.total + 0.5 }, two]) }],
    ['a proof with padding', { body: withSlices([{ ...one, proof: proof + '=' }, two]) }],
    ['a proof a byte short', { body: withSlices([{ ...one, proof: proof.slice(0, -3) }, two]) }],
    ['a proof with a coordinate plus the base field', { body: withSlices([{ ...one, proof: plusField(proof) }, two]) }],
    ['a body that is not an object', { body: [made.body] }],
    ['a folder id in another spelling', { folder: `1${tutor.folder}` }],
    ['a label that is not text', { label: 7 }],
  ] as const) {
    assert.equal(await checkReportsProof({ ...good, ...(changed as object) } as typeof good), null, what)
  }
  assert.deepEqual(await checkReportsProof({ ...good, body: { ...made.body, note: 'hi' } }), expected)
  assert.deepEqual(await checkReportsProof({ ...good, body: withSlices([{ ...one, note: 'hi' }, two]) }), expected)
})

test('it is made only on a reports list, for a label that is text', async () => {
  await assert.rejects(reportsProof({ seed: SEED, list: TRUST_LIST, label: LABEL, artifacts: REPORTS }), /reports list/)
  await assert.rejects(reportsProof({ seed: SEED, list: REPORTS_LIST, label: 7 as never, artifacts: REPORTS }), /text/)
})
