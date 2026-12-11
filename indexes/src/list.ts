// The lists an index publishes (../README.md, The lists), and how an app takes one in.
//
// A line is a profile id and its numbers: one for the reports list, three for the trust list, each a
// whole number below 2^32 whose meaning is the index's. The tree sorts lines by each profile id's
// number, its lowest 252 bits, since circomlib's comparators take numbers no wider. Each leaf is
// Poseidon(number, next, numbers…), `next` being the next line's number: the first leaf is number 0
// with 0s, standing below every profile id, and the last leaf's next is 2^252, above every one. So
// exactly one leaf answers for any number: its own line, or else the one below it, which shows it is
// not listed. The leaves, then 0s, fill a tree of depth 20, each node Poseidon(left, right): the
// facts list's recipe in verifiers/, deeper.
//
// An index serves a list as four blocks, each its length in 4 bytes, big-endian, then its bytes: the
// signing's three (signing.ts), then the lines back to back, each the profile id's 32 bytes and its
// numbers, 4 bytes each, big-endian, in any order. The app takes it whole, so the index never learns
// which line is the person's; checks the signing; builds the tree; and refuses a list whose root is
// not the one signed.

import { BN254_R, profileIdNumber } from '@foundationforest/keys'
import { readBlocks } from '@foundationforest/hosts'
import { base58, base64urlnopad } from '@scure/base'
import { poseidon2 } from 'poseidon-lite/poseidon2'
import { poseidon3 } from 'poseidon-lite/poseidon3'
import { poseidon5 } from 'poseidon-lite/poseidon5'
import { type IndexKey, keyBytes } from './key.ts'
import { type Kind, type Signing, readSigning, signRoot } from './signing.ts'

/** The tree's depth: a list holds at most 2^DEPTH - 1 lines, beside its first leaf. */
export const DEPTH = 20
/** Every number a line holds is below this. */
export const BOUND = 2 ** 32
/** A profile id's number in a list is its lowest NUMBER_BITS bits. */
export const NUMBER_BITS = 252
/** The last leaf's next: above every number. */
export const END = 2n ** BigInt(NUMBER_BITS)
/** How many numbers each line of a list holds. */
export const WIDTH: Record<Kind, number> = { reports: 1, trust: 3 }
/** The most lines a list holds. */
export const MAX_LINES = 2 ** DEPTH - 1

/** One line as an index writes it: a profile id in base58 and its numbers. */
export type Line = { profileId: string; numbers: number[] }

/** A leaf of the tree: a number, the next line's number, and the numbers. */
export type Leaf = { number: bigint; next: bigint; numbers: number[] }

/** A list an app has taken in: its signing, read and checked, and its tree. */
export type List = Omit<Signing, 'bytes'> & {
  /** The index key that signed it, in lowercase hex. */
  key: string
  /** The signing as an entry carries it: its bytes in base64url without padding. */
  signing: string
  /** The leaf that answers for a profile id's number, its place, its path, and whether it is that profile's own line. */
  lookup(id: bigint): { leaf: Leaf; index: number; siblings: bigint[]; listed: boolean }
}

/** A profile id's number in a list: its lowest 252 bits. */
export const numberOf = (id: bigint): bigint => id & (END - 1n)

/** A leaf's hash: Poseidon of its number, its next and its numbers. The two widths are two hashes. */
export function leafHash(leaf: Leaf): bigint {
  const inputs = [leaf.number, leaf.next, ...leaf.numbers.map(BigInt)]
  if (leaf.numbers.length === WIDTH.reports) return poseidon3(inputs)
  if (leaf.numbers.length === WIDTH.trust) return poseidon5(inputs)
  throw new RangeError('a leaf holds 1 or 3 numbers')
}

// The root of a tree of 2^d leaves, all 0, for each d: what stands beside the lines' last node.
const ZEROS = [0n]
for (let d = 0; d < DEPTH; d++) ZEROS.push(poseidon2([ZEROS[d]!, ZEROS[d]!]))

/**
 * The leaves and the tree's levels, from the lines' numbers in any order. Refuses a number 0 (the
 * first leaf's), a number twice, and more than MAX_LINES lines.
 */
function treeOf(lines: Array<{ number: bigint; numbers: number[] }>, width: number) {
  if (lines.length > MAX_LINES) throw new RangeError(`a list holds at most ${MAX_LINES} lines`)
  const sorted = [...lines].sort((a, b) => (a.number < b.number ? -1 : a.number > b.number ? 1 : 0))
  sorted.forEach((line, i) => {
    if (line.number === 0n) throw new Error("a line's number is 0, the first leaf's")
    if (i > 0 && sorted[i - 1]!.number === line.number) throw new Error('two lines for one number')
  })
  const numbers = [0n, ...sorted.map((l) => l.number)]
  const leaves: Leaf[] = numbers.map((number, i) => ({ number, next: numbers[i + 1] ?? END, numbers: i === 0 ? Array<number>(width).fill(0) : sorted[i - 1]!.numbers }))
  const levels: bigint[][] = [leaves.map(leafHash)]
  for (let d = 0; d < DEPTH; d++) {
    const below = levels[d]!
    levels.push(Array.from({ length: Math.ceil(below.length / 2) }, (_, i) => poseidon2([below[2 * i]!, below[2 * i + 1] ?? ZEROS[d]!])))
  }
  return { numbers, leaves, levels, root: levels[DEPTH]![0]! }
}

/** A number below 2^32, from a line's numbers. */
function checkNumbers(numbers: unknown, width: number): asserts numbers is number[] {
  if (!Array.isArray(numbers) || numbers.length !== width || !numbers.every((n) => Number.isSafeInteger(n) && n >= 0 && n < BOUND)) {
    throw new RangeError(`a line holds ${width} whole numbers below 2^32`)
  }
}

function linesOf(lines: Line[], kind: Kind) {
  if (!Array.isArray(lines)) throw new Error('lines are an array')
  return lines.map((line) => {
    checkNumbers(line.numbers, WIDTH[kind])
    return { number: numberOf(profileIdNumber(line.profileId)), numbers: line.numbers }
  })
}

/**
 * For an index: a list as it serves it, signed at `time`. Call it when the list changes, or on a
 * schedule, and serve the bytes it gives to everyone, never once for each request: a proof's entry
 * shows its signing, so a signing for each download would tie a download to the folders that show
 * it (../README.md, The lists). A reports list names the labels a reports proof made on it walks; a
 * trust list names none. Refuses a profile id in any other spelling, a number out of range, two
 * lines for one profile id's number, and more than MAX_LINES lines.
 */
export function listBytes(index: IndexKey, input: { kind: Kind; lines: Line[]; time: number; days: number; labels?: string[] }): Uint8Array {
  const { kind, lines } = input
  if (kind !== 'reports' && kind !== 'trust') throw new Error('a list is reports or trust')
  if (Array.isArray(lines) && lines.length > MAX_LINES) throw new RangeError(`a list holds at most ${MAX_LINES} lines`)
  if ((kind === 'reports') !== (input.labels !== undefined)) throw new Error('a reports list names its labels, and a trust list none')
  const root = treeOf(linesOf(lines, kind), WIDTH[kind]).root
  const signing = signRoot(index, { root, time: input.time, days: input.days, labels: input.labels })
  const width = WIDTH[kind]
  const body = new Uint8Array(lines.length * (32 + 4 * width))
  lines.forEach((line, i) => {
    const at = i * (32 + 4 * width)
    body.set(base58.decode(line.profileId), at)
    line.numbers.forEach((n, j) => new DataView(body.buffer).setUint32(at + 32 + 4 * j, n))
  })
  const out = new Uint8Array(signing.length + 4 + body.length)
  out.set(signing)
  new DataView(out.buffer).setUint32(signing.length, body.length)
  out.set(body, signing.length + 4)
  return out
}

/**
 * For an app: take in a list as an index serves it, signed by this index key. Refuses any other
 * framing, a signing this key did not sign, a line cut short, a profile id at or above BN254's
 * order, two lines for one number, more than MAX_LINES lines, and a root other than the signed one.
 */
export function readList(bytes: Uint8Array, key: string): List {
  const [text, middle, signature, body] = readBlocks(bytes, 4) as [Uint8Array, Uint8Array, Uint8Array, Uint8Array]
  const signingBytes = bytes.subarray(0, 12 + text.length + middle.length + signature.length)
  const signing = readSigning(signingBytes, keyBytes(key))
  const width = WIDTH[signing.kind]
  const size = 32 + 4 * width
  if (body.length % size !== 0) throw new Error(`a ${signing.kind} line is ${size} bytes`)
  if (body.length / size > MAX_LINES) throw new RangeError(`a list holds at most ${MAX_LINES} lines`)
  const view = new DataView(body.buffer, body.byteOffset, body.byteLength)
  const lines = Array.from({ length: body.length / size }, (_, i) => {
    const at = i * size
    const id = body.subarray(at, at + 32).reduce((v, b) => (v << 8n) | BigInt(b), 0n)
    if (id >= BN254_R) throw new Error("a profile id is a number below BN254's order")
    return { number: numberOf(id), numbers: Array.from({ length: width }, (_, j) => view.getUint32(at + 32 + 4 * j)) }
  })
  const { numbers, leaves, levels, root } = treeOf(lines, width)
  if (root !== signing.root) throw new Error('the lines do not make the root the index signed')

  const { bytes: _, ...read } = signing
  return {
    ...read,
    key,
    signing: base64urlnopad.encode(signing.bytes),
    lookup(id) {
      const number = numberOf(id)
      // The last leaf whose number is at or below this one: the first leaf's is 0, so there is one.
      let lo = 0
      let hi = numbers.length - 1
      while (lo < hi) {
        const mid = (lo + hi + 1) >> 1
        if (numbers[mid]! <= number) lo = mid
        else hi = mid - 1
      }
      const siblings = levels.slice(0, DEPTH).map((level, d) => level[(lo >> d) ^ 1] ?? ZEROS[d]!)
      return { leaf: leaves[lo]!, index: lo, siblings, listed: numbers[lo] === number }
    },
  }
}
