// The reports proof, end to end: keys/'s test person, a reports list holding lines for them and for
// someone else, a proof for their profile tutoring/tutor kept in its folder, a reader that takes the
// folder id from where it read the entry, the label from the folder's profile entry and the profile
// id from a verification proof it trusts, and every way it must fail, through the library and at
// the circuit.

import assert from 'node:assert/strict'
import { after, test } from 'node:test'
import { groth16 } from 'snarkjs'
import { base58, base64urlnopad } from '@scure/base'
import { BN254_R, profileId, profileIdNumber } from '@foundationforest/keys'
import { entry } from '@foundationforest/hosts'
import { madeForOf } from '@foundationforest/verifiers'
import { poseidon2 } from 'poseidon-lite/poseidon2'
import { poseidon4 } from 'poseidon-lite/poseidon4'
import { END, type List } from '../src/list.ts'
import { BN254_P, holds, prove as proveFor } from '../src/proof.ts'
import { REPORTS_PROOF_KEY } from '../src/reports-key.ts'
import { labelsNumber, reportsInput, slicesOf } from '../src/reports.ts'
import { hashNumber, secretNumber } from '../src/secret.ts'
import { REPORTS_PATH, REPORTS_SLOTS, REPORTS_VERSION, type Reports, type ReportsBody, checkReportsProof, readList, reportsProof } from '../src/index.ts'
import {
  DAYS, LABEL, LABELS, MINE, MY_TOTAL, NO_WITNESS, OTHER_LABEL, PROFILE_ID, REPORTS, REPORTS_LIST, REPORT_LINES, SEED, THEIR_PROFILE_ID, THEIR_SEED,
  TRUST_LIST, T0, folderOf, index, otherIndex, reportsBytes, stopCurve,
} from './fixtures.ts'

after(stopCurve)

const made = await reportsProof({ seed: SEED, list: REPORTS_LIST, label: LABEL, artifacts: REPORTS })
const tutor = await folderOf(SEED, LABEL)
const { shown } = await tutor.read(entry(tutor.writer, made.path, made.body, T0))
const good = { path: made.path, body: made.body, folder: shown.folder, label: shown.label, profileId: PROFILE_ID }
const expected = { key: index.key, total: MY_TOTAL, labels: LABELS, time: T0, days: DAYS }

/** Someone else's folder under the same label, and my own other profile's folder, stating this label. */
const theirs = await folderOf(THEIR_SEED, LABEL)
const mine = await folderOf(SEED, OTHER_LABEL, LABEL)

const SECRET = await secretNumber(SEED)
const THEIR_SECRET = await secretNumber(THEIR_SEED)
const SLICES = slicesOf(LABELS)
/** The counts of my two slices: tutoring/tutor and tutoring/student, then rooms/guest. */
const COUNTS = [MINE[LABEL] + MINE[OTHER_LABEL], MINE['rooms/guest']] as const
/** A blind a test chooses, where the library would pick a random one. */
const BLIND = 123456789n
/** The same index's newer signing, of another list: one report more on every line. */
const NEWER = readList(reportsBytes(REPORT_LINES.map((l) => ({ ...l, numbers: [l.numbers[0]! + 1] })), index, LABELS, T0 + 1), index.key)

/**
 * The circuit's input for one slice, straight through snarkjs, past every check the library makes
 * first: by default the first slice, taking in 0 and passing on behind BLIND.
 */
const inputOf = (slice = SLICES[0]!, secret = SECRET, list = REPORTS_LIST) =>
  reportsInput(secret, list, { slice, label: LABEL, profileId: profileIdNumber(PROFILE_ID), madeFor: madeForOf(tutor.folder), sumIn: 0n, blindIn: 0n, blindOut: BLIND })
const prove = (input: Record<string, unknown>) => groth16.fullProve(input, REPORTS.wasm, REPORTS.zkey)
/**
 * One slice proven with the sum and blinds a test chooses, for whichever person, folder and list:
 * its proof, and the hidden sum it passes on.
 */
async function sliceOf(o: { slice: string[]; sumIn: bigint; blindIn: bigint; blindOut: bigint; secret?: bigint; list?: List; profileId?: string; folder?: string }) {
  const made = reportsInput(o.secret ?? SECRET, o.list ?? REPORTS_LIST, {
    slice: o.slice, label: LABEL, profileId: profileIdNumber(o.profileId ?? PROFILE_ID), madeFor: madeForOf(o.folder ?? tutor.folder), sumIn: o.sumIn, blindIn: o.blindIn, blindOut: o.blindOut,
  })
  return { ...made, proof: await proveFor(made.input, made.publicNumbers, REPORTS) }
}
/** My two slices made by hand with BLIND, as the library would make them with a random blind. */
const ONE = await sliceOf({ slice: SLICES[0]!, sumIn: 0n, blindIn: 0n, blindOut: BLIND })
const TWO = await sliceOf({ slice: SLICES[1]!, sumIn: BigInt(COUNTS[0]), blindIn: BLIND, blindOut: 0n })
const byHand = (slices: unknown, total = MY_TOTAL): ReportsBody => ({ ...made.body, total, slices: slices as ReportsBody['slices'] })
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

test("a reports proof kept in the profile's folder holds there: one total, one slice for every four labels, in order", async () => {
  assert.equal(REPORTS_SLOTS, 4)
  assert.equal(made.path, `${REPORTS_PATH}/${index.key}`)
  assert.deepEqual(Object.keys(made.body).sort(), ['signing', 'slices', 'total', 'version'])
  assert.equal(made.body.version, REPORTS_VERSION)
  assert.equal(made.body.signing, REPORTS_LIST.signing)
  assert.equal(made.body.total, MY_TOTAL)
  assert.deepEqual(SLICES, [LABELS.slice(0, 4), LABELS.slice(4)])
  // Each slice but the last carries only its hidden sum and its proof; the last only its proof.
  assert.deepEqual(made.body.slices.map((s) => Object.keys(s).sort()), [['hiddenSum', 'proof'], ['proof']])
  assert.match(made.body.slices[0]!.hiddenSum!, /^[1-9][0-9]*$/)
  assert.deepEqual(await checkReportsProof(good), expected)
  // The slices made by hand, with a blind of the test's, hold the same way.
  assert.equal(ONE.counted, COUNTS[0])
  assert.equal(TWO.counted, COUNTS[1])
  assert.deepEqual(await checkReportsProof({ ...good, body: byHand([{ hiddenSum: String(ONE.after), proof: ONE.proof }, { proof: TWO.proof }]) }), expected)
  // A profile id above 2^252 is among the ones counted.
  const counted = await Promise.all(Object.keys(MINE).map(async (label) => profileIdNumber(await profileId(SEED, label))))
  assert.ok(counted.some((n) => n >= END))
})

test('copied to another folder, it fails there, whatever that folder states', async () => {
  for (const [what, copy, id] of [['theirs', theirs, THEIR_PROFILE_ID], ['my other profile', mine, await profileId(SEED, OTHER_LABEL)]] as const) {
    const { shown: there } = await copy.read(entry(copy.writer, made.path, made.body, T0))
    assert.equal(there.label, LABEL)
    assert.equal(await checkReportsProof({ ...good, folder: there.folder }), null, what)
    assert.equal(await checkReportsProof({ ...good, folder: there.folder, profileId: id }), null, what)
  }
  assert.equal(await holds(REPORTS_PROOF_KEY, ONE.publicNumbers, ONE.proof), true)
  assert.equal(await holds(REPORTS_PROOF_KEY, [...ONE.publicNumbers.slice(0, 6), ONE.publicNumbers[6]! + 1n], ONE.proof), false)
})

test('it holds only for the profile id the reader got from a verification proof, and carries none of its own', async () => {
  for (const [what, id] of [
    ['their profile id', THEIR_PROFILE_ID],
    ['my profile id under another label', await profileId(SEED, OTHER_LABEL)],
    ['the profile id in another spelling', `1${PROFILE_ID}`],
    ['no profile id', undefined],
  ] as const) {
    assert.equal(await checkReportsProof({ ...good, profileId: id as string }), null, what)
  }
  // A profile id in the body is a field the reader does not know: skipped, whatever it says.
  assert.deepEqual(await checkReportsProof({ ...good, body: { ...made.body, profileId: THEIR_PROFILE_ID } }), expected)
})

test("it counts no profile that is not the person's", async () => {
  // At the circuit: my slice with the tutoring/tutor slot given their tutoring/tutor line, 7 reports.
  const theirLine = leafOf(profileIdNumber(THEIR_PROFILE_ID))
  assert.equal(theirLine.reports, 7)
  await assert.rejects(prove(withLeaf(inputOf().input, 1, theirLine)), NO_WITNESS)
  // Or any line of mine under another label.
  await assert.rejects(prove(withLeaf(inputOf().input, 1, leafOf(profileIdNumber(await profileId(SEED, OTHER_LABEL))))), NO_WITNESS)
  // Their proof secret, shown on my profile id: no witness.
  await assert.rejects(prove(inputOf(SLICES[0], THEIR_SECRET).input), NO_WITNESS)
  // Their own proof, for their own profile under the same label: in their folder, for their profile
  // id, it holds with their 7; their 3 under cars/driver, a label the signing does not name, are not
  // counted. In my folder, for my profile id, it fails.
  const their = await reportsProof({ seed: THEIR_SEED, list: REPORTS_LIST, label: LABEL, artifacts: REPORTS })
  assert.equal(((await checkReportsProof({ ...good, folder: theirs.folder, body: their.body, profileId: THEIR_PROFILE_ID })) as Reports | null)?.total, 7)
  assert.equal(await checkReportsProof({ ...good, body: their.body }), null)
  assert.equal(await checkReportsProof({ ...good, body: their.body, profileId: THEIR_PROFILE_ID }), null)
})

test('it cannot show a listed profile as unlisted', async () => {
  const myNumber = REPORTS_LIST.lookup(profileIdNumber(PROFILE_ID)).leaf.number
  // The line just below mine shows a gap only where there is one.
  await assert.rejects(prove(withLeaf(inputOf().input, 1, leafOf(myNumber - 1n))), NO_WITNESS)
  // The first leaf, number 0, for a listed slot: its next is not above my number.
  await assert.rejects(prove(withLeaf(inputOf().input, 1, leafOf(0n))), NO_WITNESS)
})

test('the slices add up to the total the entry states, from 0, each adding only its own counts', async () => {
  const [one, two] = made.body.slices
  // A stated total that is not where the hidden sums end.
  for (const total of [MY_TOTAL - 1, MY_TOTAL + 1, 0, COUNTS[0], COUNTS[1]]) {
    assert.equal(await checkReportsProof({ ...good, body: { ...made.body, total } }), null, `a total of ${total}`)
  }
  // A hidden sum changed.
  assert.equal(await checkReportsProof({ ...good, body: withSlices([{ ...one, hiddenSum: String(BigInt(one!.hiddenSum!) + 1n) }, two]) }), null)
  // A start other than 0: the first slice takes in BN254's order less 3, so its 3 reports pass on 0,
  // and the entry states 5. Each proof holds for its own public numbers; the reader, who starts
  // from Poseidon(0, 0), refuses the entry.
  const below = await sliceOf({ slice: SLICES[0]!, sumIn: BN254_R - 3n, blindIn: 0n, blindOut: BLIND })
  assert.equal(below.after, poseidon2([0n, BLIND]))
  const rest = await sliceOf({ slice: SLICES[1]!, sumIn: 0n, blindIn: BLIND, blindOut: 0n })
  assert.equal(rest.after, poseidon2([5n, 0n]))
  assert.equal(await holds(REPORTS_PROOF_KEY, below.publicNumbers, below.proof), true)
  assert.equal(await holds(REPORTS_PROOF_KEY, rest.publicNumbers, rest.proof), true)
  assert.equal(await checkReportsProof({ ...good, body: byHand([{ hiddenSum: String(below.after), proof: below.proof }, { proof: rest.proof }], 5) }), null)
  // At the circuit: a slice whose hidden sums are not the sum it takes in, and that sum plus its
  // own counts, has no witness.
  const { input } = inputOf()
  await assert.rejects(prove({ ...input, before: poseidon2([1n, 0n]) }), NO_WITNESS)
  await assert.rejects(prove({ ...input, after: poseidon2([BigInt(COUNTS[0] - 1), BLIND]) }), NO_WITNESS)
  await assert.rejects(prove({ ...input, after: poseidon2([BigInt(COUNTS[0]), BLIND + 1n]) }), NO_WITNESS)
})

test('it skips no label: every slice, in order, each for its own labels', async () => {
  const [one, two] = made.body.slices
  assert.equal(await checkReportsProof({ ...good, body: withSlices([one]) }), null, 'a slice left out')
  assert.equal(await checkReportsProof({ ...good, body: byHand([{ proof: ONE.proof }], COUNTS[0]) }), null, 'a slice left out, the total its sum')
  assert.equal(await checkReportsProof({ ...good, body: withSlices([one, two, two]) }), null, 'a slice more')
  assert.equal(await checkReportsProof({ ...good, body: withSlices([two, one]) }), null, 'two slices swapped')
  assert.equal(await checkReportsProof({ ...good, body: withSlices([{ ...one, proof: two!.proof }, { proof: one!.proof }]) }), null, 'two proofs swapped')
  // A slice proven for the second slice's labels with rooms/guest left out: it holds for those
  // labels, chained from my first slice, and fails in the place of the slice the signing names.
  const skipping = await sliceOf({ slice: ['jobs/worker'], sumIn: BigInt(COUNTS[0]), blindIn: BLIND, blindOut: 0n })
  assert.equal(skipping.counted, 0)
  assert.equal(await holds(REPORTS_PROOF_KEY, skipping.publicNumbers, skipping.proof), true)
  assert.equal(await checkReportsProof({ ...good, body: byHand([{ hiddenSum: String(ONE.after), proof: ONE.proof }, { proof: skipping.proof }], COUNTS[0]) }), null)
  // At the circuit: the right labels number, with a slot walking another label: no witness.
  const { input } = inputOf()
  const swapped = [...(input.slotLabels as bigint[])]
  swapped[1] = hashNumber(`forest/profile/${OTHER_LABEL}`)
  await assert.rejects(prove({ ...input, slotLabels: swapped }), NO_WITNESS)
  assert.equal(labelsNumber(SLICES[1]!), poseidon4([...SLICES[1]!.map((l) => hashNumber(`forest/profile/${l}`)), 0n, 0n]))
})

test("a slice taken from another signing, or from another person's proof, fails in its place", async () => {
  // My second slice on the newer signing, chained from my first: its 6 reports under rooms/guest,
  // on another root.
  const newer = await sliceOf({ slice: SLICES[1]!, list: NEWER, sumIn: BigInt(COUNTS[0]), blindIn: BLIND, blindOut: 0n })
  assert.equal(newer.counted, COUNTS[1] + 1)
  assert.equal(await checkReportsProof({ ...good, body: byHand([{ hiddenSum: String(ONE.after), proof: ONE.proof }, { proof: newer.proof }], COUNTS[0] + newer.counted) }), null)
  // Their second slice, made for their folder and profile id and chained from my first: they hold
  // no rooms/guest reports, so it would drop my 5. It holds for its own public numbers, and fails in
  // my entry.
  const their = await sliceOf({ slice: SLICES[1]!, secret: THEIR_SECRET, profileId: THEIR_PROFILE_ID, folder: theirs.folder, sumIn: BigInt(COUNTS[0]), blindIn: BLIND, blindOut: 0n })
  assert.equal(their.counted, 0)
  assert.equal(await holds(REPORTS_PROOF_KEY, their.publicNumbers, their.proof), true)
  assert.equal(await checkReportsProof({ ...good, body: byHand([{ hiddenSum: String(ONE.after), proof: ONE.proof }, { proof: their.proof }], COUNTS[0]) }), null)
})

test('two proofs share no hidden number: made again, in another of my folders, or on another signing', async () => {
  const again = await reportsProof({ seed: SEED, list: REPORTS_LIST, label: LABEL, artifacts: REPORTS })
  const elsewhere = await reportsProof({ seed: SEED, list: REPORTS_LIST, label: OTHER_LABEL, artifacts: REPORTS })
  const later = await reportsProof({ seed: SEED, list: NEWER, label: LABEL, artifacts: REPORTS })
  const hidden = [made, again, elsewhere, later].map((p) => p.body.slices[0]!.hiddenSum)
  assert.equal(new Set(hidden).size, 4)
  assert.deepEqual(await checkReportsProof({ ...good, body: again.body }), expected)
  // My other profile's proof holds in its own folder, for its own profile id: the same total, as
  // every proof one person makes on one signing shows.
  const student = await folderOf(SEED, OTHER_LABEL)
  assert.deepEqual(await checkReportsProof({ path: elsewhere.path, body: elsewhere.body, folder: student.folder, label: OTHER_LABEL, profileId: await profileId(SEED, OTHER_LABEL) }), expected)
  assert.deepEqual(await checkReportsProof({ ...good, body: later.body }), { ...expected, total: MY_TOTAL + 3, time: T0 + 1 })
})

test('a blank slot counts 0, even where the list holds a line for the profile id it looks up', async () => {
  // The profile id a blank slot looks up: Poseidon(secret, 0). An index that lists it gains nothing.
  const blankId = poseidon2([SECRET, 0n])
  const spelled = base58.encode(Uint8Array.from({ length: 32 }, (_, i) => Number((blankId >> BigInt(8 * (31 - i))) & 0xffn)))
  const list = readList(reportsBytes([...REPORT_LINES, { profileId: spelled, numbers: [9] }]), index.key)
  assert.equal(list.lookup(blankId).listed, true)
  const { input, publicNumbers, counted } = inputOf(SLICES[1], SECRET, list)
  assert.equal(counted, MINE['rooms/guest'])
  const { publicSignals } = await prove(input)
  // The public numbers, in the circuit's order: before, after, labels, root, profile id, label
  // hash, made for.
  assert.deepEqual(publicSignals.map(BigInt), publicNumbers)
  assert.equal(BigInt(publicSignals[1]!), poseidon2([BigInt(MINE['rooms/guest']), BLIND]))
})

test('it holds only on a list the index key its path names has signed', async () => {
  // A proof made on another index's list holds under that index's key, and under no other.
  const otherList = readList(reportsBytes(REPORT_LINES, otherIndex), otherIndex.key)
  const other = await reportsProof({ seed: SEED, list: otherList, label: LABEL, artifacts: REPORTS })
  assert.deepEqual(await checkReportsProof({ ...good, path: other.path, body: other.body }), { ...expected, key: otherIndex.key })
  assert.equal(await checkReportsProof({ ...good, path: made.path, body: other.body }), null)
  assert.equal(await checkReportsProof({ ...good, path: other.path, body: made.body }), null)
  // The same index's newer signing, of another list: the proof does not hold on its root.
  assert.equal(await checkReportsProof({ ...good, body: { ...made.body, signing: NEWER.signing } }), null)
  // A signing that names other labels: the slices no longer follow it.
  const fewer = readList(reportsBytes(REPORT_LINES, index, LABELS.slice(0, 4)), index.key)
  assert.equal(await checkReportsProof({ ...good, body: { ...made.body, signing: fewer.signing } }), null)
  // A trust list's signing, by the same key.
  assert.equal(await checkReportsProof({ ...good, body: { ...made.body, signing: TRUST_LIST.signing } }), null)
})

test('a proof speaks of its list: it holds on any signing of that list, and on none whose labels differ', async () => {
  // The same lines and labels, signed again later and signed by another index key: the same root.
  const later = readList(reportsBytes(REPORT_LINES, index, LABELS, T0 + 1), index.key)
  const elsewhere = readList(reportsBytes(REPORT_LINES, otherIndex), otherIndex.key)
  assert.equal(later.root, REPORTS_LIST.root)
  assert.equal(elsewhere.root, REPORTS_LIST.root)
  assert.deepEqual(await checkReportsProof({ ...good, body: { ...made.body, signing: later.signing } }), { ...expected, time: T0 + 1 })
  assert.deepEqual(
    await checkReportsProof({ ...good, path: `${REPORTS_PATH}/${otherIndex.key}`, body: { ...made.body, signing: elsewhere.signing } }),
    { ...expected, key: otherIndex.key },
  )
  // The same lines under labels that differ, in the same two slices: in another order, or one more
  // at the end. The root is the same; the labels are not, and the proof fails.
  for (const labels of [[LABELS[1]!, LABELS[0]!, ...LABELS.slice(2)], [...LABELS, 'cars/driver']]) {
    const other = readList(reportsBytes(REPORT_LINES, index, labels, T0 + 1), index.key)
    assert.equal(other.root, REPORTS_LIST.root)
    assert.equal(await checkReportsProof({ ...good, body: { ...made.body, signing: other.signing } }), null, labels.join(' '))
  }
})

test("it is shown only on a profile whose label the signing names, so that profile's own reports are counted", async () => {
  const walked = ['people', 'rooms/host', 'rooms/guest', 'jobs/worker']
  const unwalked = readList(reportsBytes(REPORT_LINES, index, walked), index.key)
  await assert.rejects(reportsProof({ seed: SEED, list: unwalked, label: LABEL, artifacts: REPORTS }), /label the signing names/)
  // Made at the circuit, past the library: one slice, my 5 under rooms/guest, shown on my
  // tutoring/tutor profile, whose own 2 no slot walks. It holds for its own public numbers; a
  // reader refuses it.
  const one = await sliceOf({ slice: walked, list: unwalked, sumIn: 0n, blindIn: 0n, blindOut: 0n })
  assert.equal(one.counted, MINE['rooms/guest'])
  assert.equal(await holds(REPORTS_PROOF_KEY, one.publicNumbers, one.proof), true)
  const body = { signing: unwalked.signing, version: REPORTS_VERSION, total: one.counted, slices: [{ proof: one.proof }] }
  assert.equal(await checkReportsProof({ ...good, body }), null)
})

test('a proof of three slices passes its hidden sums on twice, from 0 to the total', async () => {
  const labels = [...LABELS, 'cars/driver', 'cars/rider', 'pets/sitter', 'pets/owner']
  const list = readList(reportsBytes([...REPORT_LINES, { profileId: await profileId(SEED, 'pets/sitter'), numbers: [4] }], index, labels), index.key)
  const three = await reportsProof({ seed: SEED, list, label: LABEL, artifacts: REPORTS })
  assert.deepEqual(three.body.slices.map((s) => Object.keys(s).sort()), [['hiddenSum', 'proof'], ['hiddenSum', 'proof'], ['proof']])
  // My 4 under pets/sitter are counted; their 3 under cars/driver, a label it names now, are not.
  assert.equal(three.body.total, MY_TOTAL + 4)
  const at = { ...good, body: three.body }
  assert.deepEqual(await checkReportsProof(at), { ...expected, total: MY_TOTAL + 4, labels })
  const [one, two, last] = three.body.slices
  const withThree = (slices: unknown[]) => ({ ...at, body: { ...three.body, slices: slices as ReportsBody['slices'] } })
  assert.equal(await checkReportsProof(withThree([one, { ...two, hiddenSum: String(BigInt(two!.hiddenSum!) + 1n) }, last])), null, 'the middle hidden sum changed')
  assert.equal(await checkReportsProof(withThree([{ ...one, hiddenSum: two!.hiddenSum }, { ...two, hiddenSum: one!.hiddenSum }, last])), null, 'two hidden sums swapped')
  assert.equal(await checkReportsProof(withThree([one, last])), null, 'the middle slice left out')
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
  // The path's key, the folder, the label and the profile id are looked at first: any of them in
  // another spelling, and the answer is null, whatever the version.
  for (const changed of [{ path: `${REPORTS_PATH}/${index.key.toUpperCase()}` }, { folder: `1${tutor.folder}` }, { label: 7 }, { profileId: `1${PROFILE_ID}` }]) {
    assert.equal(await checkReportsProof({ ...good, ...changed, body: { version: '2' } } as typeof good), null, Object.keys(changed)[0])
  }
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
  const hiddenSum = one!.hiddenSum!
  for (const [what, changed] of [
    ['a path with the key in upper case', { path: `${REPORTS_PATH}/${index.key.toUpperCase()}` }],
    ['a path with a segment more', { path: `${made.path}/x` }],
    ['the trust path', { path: `proof/trust/${index.key}` }],
    ['no signing', { body: { ...made.body, signing: undefined } }],
    ['a signing a byte short', { body: { ...made.body, signing: made.body.signing.slice(0, -2) } }],
    ['a signing with padding', { body: { ...made.body, signing: made.body.signing + '=' } }],
    ['no total', { body: { ...made.body, total: undefined } }],
    ['a total as text', { body: { ...made.body, total: String(MY_TOTAL) } }],
    ['a total below 0', { body: { ...made.body, total: -1 } }],
    ['a total with a fraction', { body: { ...made.body, total: MY_TOTAL + 0.5 } }],
    ['a total past whole numbers JSON keeps', { body: { ...made.body, total: 2 ** 53 } }],
    ['slices not an array', { body: withSlices(one) }],
    ['a slice not an object', { body: withSlices([proof, two]) }],
    ['no hidden sum on a slice before the last', { body: withSlices([{ proof }, two]) }],
    ['a hidden sum as a number', { body: withSlices([{ ...one, hiddenSum: Number(hiddenSum) }, two]) }],
    ['a hidden sum with a leading 0', { body: withSlices([{ ...one, hiddenSum: `0${hiddenSum}` }, two]) }],
    ["a hidden sum plus BN254's order", { body: withSlices([{ ...one, hiddenSum: String(BigInt(hiddenSum) + BN254_R) }, two]) }],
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
  // The last slice's hidden sum is Poseidon(total, 0), which the reader works out: one written there
  // is not read.
  assert.deepEqual(await checkReportsProof({ ...good, body: withSlices([one, { ...two, hiddenSum: '5' }]) }), expected)
})

test('it is made only on a reports list, for a label that is text', async () => {
  await assert.rejects(reportsProof({ seed: SEED, list: TRUST_LIST, label: LABEL, artifacts: REPORTS }), /reports list/)
  await assert.rejects(reportsProof({ seed: SEED, list: REPORTS_LIST, label: 7 as never, artifacts: REPORTS }), /text/)
})
