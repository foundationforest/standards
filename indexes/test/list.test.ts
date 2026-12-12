// The lists: an index serves one as four blocks, an app takes it whole, checks its signing, builds
// its tree and refuses anything else; and exactly one leaf answers for any profile id.

import assert from 'node:assert/strict'
import { test } from 'node:test'
import { BN254_R, profileId, profileIdNumber } from '@foundationforest/keys'
import { blocks } from '@foundationforest/hosts'
import { base58 } from '@scure/base'
import { END, MAX_LINES, listBytes, numberOf, readList } from '../src/list.ts'
import { readSigning, signRoot } from '../src/signing.ts'
import { DAYS, LABELS, REPORTS_LIST, REPORT_LINES, SEED, T0, TRUST_LINES, TRUST_LIST, index, otherIndex, reportsBytes, trustBytes } from './fixtures.ts'

/** A profile id from a number: its 32 bytes, big-endian, in base58. */
const spell = (n: bigint) => base58.encode(Uint8Array.from({ length: 32 }, (_, i) => Number((n >> BigInt(8 * (31 - i))) & 0xffn)))
/** A list's bytes apart: its signing's three blocks, and its lines. */
const parts = (bytes: Uint8Array) => {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength)
  let at = 0
  for (let i = 0; i < 3; i++) at += 4 + view.getUint32(at)
  return { signing: bytes.subarray(0, at), lines: bytes.subarray(at + 4) }
}
/** The same signing, with other lines. */
const withLines = (bytes: Uint8Array, lines: Uint8Array) => {
  const { signing } = parts(bytes)
  const framed = blocks(lines)
  const out = new Uint8Array(signing.length + framed.length)
  out.set(signing)
  out.set(framed, signing.length)
  return out
}

test('a list reads back with its signing, and answers for every profile id', async () => {
  assert.equal(REPORTS_LIST.kind, 'reports')
  assert.equal(REPORTS_LIST.key, index.key)
  assert.deepEqual(REPORTS_LIST.labels, LABELS)
  assert.equal(REPORTS_LIST.days, DAYS)
  assert.equal(REPORTS_LIST.time, T0)
  assert.equal(readSigning(parts(reportsBytes()).signing, index.publicKey).root, REPORTS_LIST.root)
  for (const line of REPORT_LINES) {
    const found = REPORTS_LIST.lookup(profileIdNumber(line.profileId))
    assert.equal(found.listed, true)
    assert.deepEqual(found.leaf.numbers, line.numbers)
    assert.equal(found.leaf.number, numberOf(profileIdNumber(line.profileId)))
    assert.equal(found.siblings.length, 20)
  }
  // An unlisted profile: the leaf below it answers, its number below and its next above.
  const unlisted = profileIdNumber(await profileId(SEED, 'nobody/here'))
  const found = REPORTS_LIST.lookup(unlisted)
  assert.equal(found.listed, false)
  assert.ok(found.leaf.number < numberOf(unlisted) && numberOf(unlisted) < found.leaf.next)
  // Below every line, the first leaf, number 0 with 0s; above every line, the last, whose next is 2^252.
  assert.deepEqual(REPORTS_LIST.lookup(1n).leaf, { number: 0n, next: REPORTS_LIST.lookup(1n).leaf.next, numbers: [0] })
  assert.equal(REPORTS_LIST.lookup(1n).index, 0)
  assert.equal(REPORTS_LIST.lookup(END - 1n).leaf.next, END)
  assert.equal(TRUST_LIST.kind, 'trust')
  assert.deepEqual(TRUST_LIST.labels, [])
  assert.deepEqual(TRUST_LIST.lookup(profileIdNumber(TRUST_LINES[0]!.profileId)).leaf.numbers, TRUST_LINES[0]!.numbers)
})

test('lines in any order make the same root; an empty list has a root too', () => {
  const reversed = readList(reportsBytes([...REPORT_LINES].reverse()), index.key)
  assert.equal(reversed.root, REPORTS_LIST.root)
  const none = readList(reportsBytes([]), index.key)
  assert.notEqual(none.root, 0n)
  assert.equal(none.lookup(5n).listed, false)
})

test('profile ids above 2^252 are listed by their lowest 252 bits', () => {
  const above = REPORT_LINES.map((l) => profileIdNumber(l.profileId)).filter((n) => n >= END)
  assert.ok(above.length > 0, 'the fixtures hold a profile id above 2^252')
  for (const n of above) assert.equal(REPORTS_LIST.lookup(n).listed, true)
})

test('an index cannot write two lines for one profile id, or for one number, or a line whose number is 0', () => {
  const [a] = REPORT_LINES
  assert.throws(() => reportsBytes([...REPORT_LINES, { profileId: a!.profileId, numbers: [9] }]), /two lines for one number/)
  // Two profile ids whose lowest 252 bits are the same: about 2^126 hashes to find, made here by hand.
  const low = 5n
  assert.throws(() => reportsBytes([{ profileId: spell(low), numbers: [1] }, { profileId: spell(low + END), numbers: [1] }]), /two lines for one number/)
  assert.throws(() => reportsBytes([{ profileId: spell(END), numbers: [1] }]), /number is 0/)
  assert.throws(() => reportsBytes([{ profileId: spell(0n), numbers: [1] }]), /number is 0/)
})

test('an app refuses a list its index signed by hand with two lines for one number, or a line whose number is 0', () => {
  /** A reports line's bytes, as an index serves it: the profile id's 32 bytes, then its number. */
  const line = (id: bigint, n: number) => {
    const out = Uint8Array.from({ length: 36 }, (_, i) => (i < 32 ? Number((id >> BigInt(8 * (31 - i))) & 0xffn) : 0))
    new DataView(out.buffer).setUint32(32, n)
    return out
  }
  // The index signs past listBytes, which would refuse these lines. readList refuses them before it
  // works out any root, so the root signed is any the index likes.
  const signed = (...lines: Uint8Array[]) => {
    const signing = signRoot(index, { root: REPORTS_LIST.root, time: T0, days: DAYS, labels: LABELS })
    const framed = blocks(Uint8Array.from(lines.flatMap((l) => [...l])))
    return Uint8Array.from([...signing, ...framed])
  }
  const mine = profileIdNumber(REPORT_LINES[0]!.profileId)
  assert.throws(() => readList(signed(line(mine, 1)), index.key), /do not make the root/, 'so framed, a line is read in')
  assert.throws(() => readList(signed(line(mine, 1), line(mine, 9)), index.key), /two lines for one number/)
  assert.throws(() => readList(signed(line(5n, 1), line(5n + END, 1)), index.key), /two lines for one number/)
  assert.throws(() => readList(signed(line(0n, 1)), index.key), /number is 0/)
  assert.throws(() => readList(signed(line(END, 1)), index.key), /number is 0/)
})

test('a line holds whole numbers below 2^32, as many as its list takes', () => {
  const [a] = REPORT_LINES
  for (const [what, numbers] of [
    ['2^32', [2 ** 32]],
    ['below 0', [-1]],
    ['a fraction', [1.5]],
    ['text', ['1']],
    ['two numbers in a reports line', [1, 2]],
    ['none', []],
  ] as const) {
    assert.throws(() => reportsBytes([{ profileId: a!.profileId, numbers: numbers as unknown as number[] }]), /whole numbers below 2\^32/, what)
  }
  assert.throws(() => trustBytes([{ profileId: a!.profileId, numbers: [1] }]), /3 whole numbers/)
  assert.throws(() => reportsBytes([{ profileId: `1${a!.profileId}`, numbers: [1] }]), Error, 'a profile id in another spelling')
  assert.throws(() => listBytes(index, { kind: 'reports', lines: [], time: T0, days: DAYS }), /names its labels/)
  assert.throws(() => listBytes(index, { kind: 'trust', lines: [], time: T0, days: DAYS, labels: LABELS }), /names its labels/)
  assert.throws(() => listBytes(index, { kind: 'other' as never, lines: [], time: T0, days: DAYS }), /reports or trust/)
})

test('an app refuses a list whose lines do not make the signed root', () => {
  const bytes = reportsBytes()
  const { lines } = parts(bytes)
  // A count changed, a profile id changed, a line dropped, a line added.
  const changed = lines.slice()
  changed[35]! ^= 1
  assert.throws(() => readList(withLines(bytes, changed), index.key), /root the index signed/)
  const other = lines.slice()
  other[31]! ^= 1
  assert.throws(() => readList(withLines(bytes, other), index.key), /root/)
  assert.throws(() => readList(withLines(bytes, lines.subarray(36)), index.key), /root/)
  // The trust list's lines under the reports list's signing.
  assert.throws(() => readList(withLines(bytes, parts(trustBytes()).lines), index.key), /36 bytes|root/)
  // The reports list's signing with the trust list's lines and the other way: refused.
  assert.throws(() => readList(withLines(trustBytes(), lines), index.key), /44 bytes|root/)
})

test('an app refuses any other framing, another key, a line cut short, or a profile id at or above BN254_R', () => {
  const bytes = reportsBytes()
  const { signing, lines } = parts(bytes)
  assert.throws(() => readList(bytes, otherIndex.key), /did not sign/)
  assert.throws(() => readList(reportsBytes(REPORT_LINES, otherIndex), index.key), /did not sign/)
  assert.throws(() => readList(Uint8Array.of(...bytes, 0), index.key), Error, 'a byte more')
  assert.throws(() => readList(signing, index.key), Error, 'no lines block')
  assert.throws(() => readList(withLines(bytes, lines.subarray(1)), index.key), /36 bytes/)
  const big = lines.slice()
  big.set(Uint8Array.from({ length: 32 }, (_, i) => Number((BN254_R >> BigInt(8 * (31 - i))) & 0xffn)), 0)
  assert.throws(() => readList(withLines(bytes, big), index.key), /below BN254's order/)
  assert.throws(() => readList(bytes, index.key.toUpperCase()), /lowercase hex/)
})

test('a list holds at most 2^20 - 1 lines', () => {
  assert.equal(MAX_LINES, 2 ** 20 - 1)
  const line = REPORT_LINES[0]!
  assert.throws(() => listBytes(index, { kind: 'reports', lines: Array(MAX_LINES + 1).fill(line), time: T0, days: DAYS, labels: LABELS }), /at most/)
  assert.throws(() => readList(withLines(reportsBytes(), new Uint8Array(36 * (MAX_LINES + 1))), index.key), /at most/)
})
