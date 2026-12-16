// The signing (../README.md, The signing): what an index signs with a list's root. Signed text, as
// hosts/conversations/ frames it: three blocks, each its length in 4 bytes, big-endian, then its bytes:
// the canonical text (hosts/'s canonical JSON), an empty block, and the index key's Ed25519
// signature over the first two with their lengths (hosts/'s signedBytes), checked by keys/'s `check`.
//
//   { "v": 1, "time": <ms>, "reports": { "root": <decimal>, "labels": [<label>, …], "days": <n> } }
//   { "v": 1, "time": <ms>, "trust": { "root": <decimal>, "days": <n> } }
//
// Its kind's own field, `reports` or `trust`, is in no other text the standards sign, and each of
// theirs (an entry's `path`, an item's `address`, a request's `request`, a handshake's `handshake`)
// is refused here, as is any field more, so a signing never reads as anything else, nor anything
// else as a signing.

import { BN254_R, check } from '@foundationforest/keys'
import { type Json, blocks, canonical, fromUtf8, parseCanonical, readBlocks, signedBytes } from '@foundationforest/hosts'
import { type IndexKey, signWith } from './key.ts'

/** The two lists an index signs. */
export type Kind = 'reports' | 'trust'

/** A signing, read and checked. */
export type Signing = {
  kind: Kind
  /** When the index signed it, in whole milliseconds since 1970: the index's word. */
  time: number
  /** The list's root. */
  root: bigint
  /** The labels a reports proof made on it walks, in order; none for a trust list. */
  labels: string[]
  /** How many days after `time` the index counts a proof made on it. */
  days: number
  /** Its bytes: the three blocks, as signed. */
  bytes: Uint8Array
}

/** Text with one UTF-8 spelling: one with a lone surrogate has none. */
export const isText = (value: unknown): value is string => typeof value === 'string' && new TextDecoder().decode(new TextEncoder().encode(value)) === value

export const isObject = (value: unknown): value is { [key: string]: unknown } => value !== null && typeof value === 'object' && !Array.isArray(value)

const isWhole = (value: unknown): value is number => Number.isSafeInteger(value) && (value as number) >= 0

const fieldsAre = (value: { [key: string]: unknown }, names: string[]) => Object.keys(value).sort().join() === [...names].sort().join()

/** A root in its one spelling: decimal text, no leading zeros, from 1 to BN254_R - 1. */
function rootOf(text: unknown): bigint {
  if (typeof text !== 'string' || !/^[1-9][0-9]{0,76}$/.test(text) || BigInt(text) >= BN254_R) {
    throw new Error("a root is decimal text, from 1 to BN254's order: a Poseidon hash, never 0")
  }
  return BigInt(text)
}

/**
 * Read a signing, and check it was signed by this index key. Refuses any other framing, text that
 * is not canonical, a field missing or more, any field in another spelling, a label twice, and a
 * signature that does not check.
 */
export function readSigning(bytes: Uint8Array, publicKey: Uint8Array): Signing {
  if (!(bytes instanceof Uint8Array)) throw new Error('a signing is bytes')
  const [textBytes, middle, signature] = readBlocks(bytes, 3) as [Uint8Array, Uint8Array, Uint8Array]
  if (middle.length !== 0) throw new Error('a signing has an empty middle block')
  const value = parseCanonical(fromUtf8(textBytes))
  if (!isObject(value)) throw new Error('a signing is an object')
  if (value.v !== 1) throw new Error('a signing is version 1')
  if (!isWhole(value.time)) throw new Error('a time is whole milliseconds since 1970')

  let read: Omit<Signing, 'time' | 'bytes'>
  if (fieldsAre(value, ['v', 'time', 'reports'])) {
    const reports = value.reports
    if (!isObject(reports) || !fieldsAre(reports, ['root', 'labels', 'days'])) throw new Error('reports is { root, labels, days }')
    const labels = reports.labels
    if (!Array.isArray(labels) || labels.length < 1 || !labels.every(isText)) throw new Error('labels are one or more texts')
    if (new Set(labels).size !== labels.length) throw new Error('a label twice')
    read = { kind: 'reports', root: rootOf(reports.root), labels, days: reports.days as number }
  } else if (fieldsAre(value, ['v', 'time', 'trust'])) {
    const trust = value.trust
    if (!isObject(trust) || !fieldsAre(trust, ['root', 'days'])) throw new Error('trust is { root, days }')
    read = { kind: 'trust', root: rootOf(trust.root), labels: [], days: trust.days as number }
  } else {
    throw new Error('a signing is { v, time, reports } or { v, time, trust }')
  }
  if (!isWhole(read.days)) throw new Error('days is a whole number')
  if (!check(publicKey, signedBytes(textBytes, middle), signature)) throw new Error('the index key did not sign this')
  return { ...read, time: value.time, bytes: bytes.slice() }
}

/**
 * For an index: sign a list's root. `labels` is given for a reports list, and left out for a trust
 * list. Refuses what readSigning refuses.
 */
export function signRoot(index: IndexKey, input: { root: bigint; time: number; days: number; labels?: string[] }): Uint8Array {
  const { root, time, days, labels } = input
  if (typeof root !== 'bigint') throw new Error('a root is a bigint')
  const list: { [key: string]: Json } = labels === undefined ? { root: root.toString(), days } : { root: root.toString(), labels, days }
  const value = { v: 1, time, [labels === undefined ? 'trust' : 'reports']: list }
  const text = new TextEncoder().encode(canonical(value))
  const empty = new Uint8Array(0)
  const bytes = blocks(text, empty, signWith(index, signedBytes(text, empty)))
  readSigning(bytes, index.publicKey)
  return bytes
}
