// The index key and the signing: a key has one spelling; a signing is exactly its fields, framed as
// hosts/conversations/ frames signed text, signed by the key that reads it; and no other text the
// standards sign reads as one.

import assert from 'node:assert/strict'
import { test } from 'node:test'
import { BN254_R } from '@foundationforest/keys'
import { blocks, canonical, signedBytes } from '@foundationforest/hosts'
import { keyBytes, signWith } from '../src/key.ts'
import { readSigning, signRoot } from '../src/signing.ts'
import { INDEX_SECRET_LENGTH, indexKey } from '../src/index.ts'
import { LABELS, T0, index, otherIndex } from './fixtures.ts'

const utf8 = (text: string) => new TextEncoder().encode(text)
const empty = new Uint8Array(0)
/** Any text, signed by a key as a signing is. */
const signed = (value: unknown, key = index, middle = empty) => {
  const text = utf8(typeof value === 'string' ? value : canonical(value as never))
  return blocks(text, middle, signWith(key, signedBytes(text, middle)))
}
const reports = { v: 1, time: T0, reports: { root: '12345', labels: LABELS, days: 30 } }
const trust = { v: 1, time: T0, trust: { root: '12345', days: 30 } }

test('an index key is 32 secret bytes, and is spelled as its public key in lowercase hex', () => {
  assert.equal(INDEX_SECRET_LENGTH, 32)
  assert.match(index.key, /^[0-9a-f]{64}$/)
  assert.deepEqual(keyBytes(index.key), index.publicKey)
  assert.throws(() => indexKey(new Uint8Array(31)), /32 bytes/)
  for (const [what, key] of [
    ['upper case', index.key.toUpperCase()],
    ['31 bytes', index.key.slice(2)],
    ['33 bytes', index.key + '00'],
    ['not hex', 'z' + index.key.slice(1)],
    ['not text', 7],
  ] as const) {
    assert.throws(() => keyBytes(key), /lowercase hex/, what)
  }
})

test('a signing reads back as signed, and its root is a Poseidon hash in decimal', () => {
  const read = readSigning(signRoot(index, { root: 12345n, time: T0, days: 30, labels: LABELS }), index.publicKey)
  assert.deepEqual({ ...read, bytes: undefined }, { kind: 'reports', time: T0, root: 12345n, labels: LABELS, days: 30, bytes: undefined })
  const t = readSigning(signRoot(index, { root: BN254_R - 1n, time: 0, days: 0 }), index.publicKey)
  assert.deepEqual([t.kind, t.root, t.labels, t.days, t.time], ['trust', BN254_R - 1n, [], 0, 0])
  assert.deepEqual(readSigning(signed(reports), index.publicKey).labels, LABELS)
})

test('a signing by another key, or with a changed byte, is refused', () => {
  assert.throws(() => readSigning(signed(reports, otherIndex), index.publicKey), /did not sign/)
  const bytes = signed(reports)
  const changed = bytes.slice()
  changed[changed.length - 1]! ^= 1
  assert.throws(() => readSigning(changed, index.publicKey), /did not sign/)
  // The time and days are signed: another time with the same signature fails.
  const other = signed({ ...reports, time: T0 + 1 })
  const swapped = blocks(utf8(canonical({ ...reports, time: T0 + 1 })), empty, bytes.subarray(bytes.length - 64))
  assert.throws(() => readSigning(swapped, index.publicKey), /did not sign/)
  assert.equal(readSigning(other, index.publicKey).time, T0 + 1)
})

test('a signing is exactly its fields, each in its one spelling', () => {
  const r = reports.reports
  for (const [what, value] of [
    ['version 2', { ...reports, v: 2 }],
    ['no version', { time: T0, reports: r }],
    ['no time', { v: 1, reports: r }],
    ['a time with a fraction', { ...reports, time: T0 + 0.5 }],
    ['a time below 0', { ...reports, time: -1 }],
    ['a time as text', { ...reports, time: String(T0) }],
    ['a field more', { ...reports, note: 'hi' }],
    ['both kinds', { ...reports, trust: trust.trust }],
    ['neither kind', { v: 1, time: T0 }],
    ['reports with no labels field', { ...reports, reports: { root: '1', days: 30 } }],
    ['reports with no label', { ...reports, reports: { ...r, labels: [] } }],
    ['a label twice', { ...reports, reports: { ...r, labels: [LABELS[0], LABELS[0]] } }],
    ['a label that is not text', { ...reports, reports: { ...r, labels: [7] } }],
    ['reports with a field more', { ...reports, reports: { ...r, note: 'hi' } }],
    ['trust with labels', { ...trust, trust: { ...trust.trust, labels: LABELS } }],
    ['days with a fraction', { ...trust, trust: { ...trust.trust, days: 1.5 } }],
    ['days below 0', { ...trust, trust: { ...trust.trust, days: -1 } }],
    ['no days', { ...trust, trust: { root: '1' } }],
    ['a root of 0', { ...trust, trust: { ...trust.trust, root: '0' } }],
    ['a root of BN254_R', { ...trust, trust: { ...trust.trust, root: String(BN254_R) } }],
    ['a root with a leading zero', { ...trust, trust: { ...trust.trust, root: '012345' } }],
    ['a root in hex', { ...trust, trust: { ...trust.trust, root: '0x3039' } }],
    ['a root as a number', { ...trust, trust: { ...trust.trust, root: 12345 } }],
    ['a root below 0', { ...trust, trust: { ...trust.trust, root: '-1' } }],
    ['an array', [reports]],
  ] as const) {
    assert.throws(() => readSigning(signed(value), index.publicKey), Error, what)
  }
  assert.throws(() => signRoot(index, { root: 0n, time: T0, days: 30 }), /never 0/)
  assert.throws(() => signRoot(index, { root: BN254_R, time: T0, days: 30 }), /root/)
  assert.throws(() => signRoot(index, { root: 1n, time: T0, days: 30, labels: [] }), /labels/)
})

test('a signing in any other framing, or text not canonical, is refused', () => {
  const text = utf8(canonical(reports))
  assert.throws(() => readSigning(signed(reports, index, utf8('x')), index.publicKey), /empty middle/)
  assert.throws(() => readSigning(signed(JSON.stringify(reports, null, 1)), index.publicKey), Error, 'spaces')
  assert.throws(() => readSigning(signed('{"v":1,"reports":{"root":"12345","labels":["people"],"days":30},"time":1}'), index.publicKey), Error, 'keys out of order')
  const bytes = signed(reports)
  assert.throws(() => readSigning(Uint8Array.of(...bytes, 0), index.publicKey), Error, 'a byte more')
  assert.throws(() => readSigning(bytes.subarray(0, -1), index.publicKey), Error, 'a byte short')
  assert.throws(() => readSigning(blocks(text, empty), index.publicKey), Error, 'two blocks')
  assert.throws(() => readSigning([...bytes] as unknown as Uint8Array, index.publicKey), /bytes/)
})

test("no other text the standards sign reads as a signing: an entry's, an item's, a request's, a handshake's", () => {
  // Each with the fields of its own kind beside a signing's, signed by the index's own key.
  for (const [what, value] of [
    ['an entry', { ...reports, path: 'proof/reports/x', folder: 'f' }],
    ['an item', { ...reports, address: 'a' }],
    ['a request', { ...trust, request: 'r' }],
    ['a handshake', { v: 1, folder: 'f', key: index.key, time: T0, handshake: { folder: 'f' } }],
    ['a handshake with a signing beside it', { ...trust, handshake: { folder: 'f' } }],
  ] as const) {
    assert.throws(() => readSigning(signed(value), index.publicKey), /a signing is/, what)
  }
})
