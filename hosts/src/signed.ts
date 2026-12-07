// Blocks, and signed text. Everything on the wire is blocks, each its length in 4 bytes, big-endian,
// then its bytes: an entry is three, an item and a knock two, a row of a page three.
//
// Signed text is what an item holds inside its lock, and what a request to list or remove a folder's
// knocks is. It is framed as an entry with no locked bytes: the canonical text, an empty block, and
// the signature. So what is signed is what an entry with that text would sign (signedBytes), and one
// reader parses both. No kind's fields are another's (an entry has `path`, an item `address`, a
// request `request`), so a signature made for one never passes for another. A knock's inside is
// canonical text with no signature (knocks.ts).

import { concat, fromUtf8, readU32, u32, utf8 } from './bytes.ts'
import { type Json, canonical, parseCanonical } from './canonical.ts'
import { fail } from './fail.ts'

/** Signed text, as made or read: its value, its text, its signature, what was signed, and its bytes. */
export type Signed = { value: { [key: string]: Json }; text: string; signature: Uint8Array; signed: Uint8Array; bytes: Uint8Array }

/** What is signed: the text and the locked bytes, each with its length in front. */
export function signedBytes(text: Uint8Array, locked: Uint8Array): Uint8Array {
  return concat(u32(text.length), text, u32(locked.length), locked)
}

/** Exactly `count` blocks, and nothing after them. Throws HostError `shape`. */
export function readBlocks(bytes: Uint8Array, count: number): Uint8Array[] {
  const blocks: Uint8Array[] = []
  let at = 0
  for (let block = 0; block < count; block++) {
    if (at + 4 > bytes.length) fail('shape', `${count} blocks, each with its length in front`)
    const length = readU32(bytes, at)
    if (at + 4 + length > bytes.length) fail('shape', 'a block runs past the end')
    blocks.push(bytes.subarray(at + 4, at + 4 + length))
    at += 4 + length
  }
  if (at !== bytes.length) fail('shape', 'bytes after the last block')
  return blocks
}

/** Units of `count` blocks each, back to back, as a request carries them. Throws HostError `shape` where a length runs past the end. */
export function splitUnits(bytes: Uint8Array, count: number): Uint8Array[] {
  const out: Uint8Array[] = []
  for (let at = 0; at < bytes.length; ) {
    const start = at
    for (let block = 0; block < count; block++) {
      if (at + 4 > bytes.length) fail('shape', `${count} blocks, each with its length in front`)
      at += 4 + readU32(bytes, at)
      if (at > bytes.length) fail('shape', 'a block runs past the end')
    }
    out.push(bytes.subarray(start, at))
  }
  return out
}

/** Blocks back to back: each its length, then its bytes. */
export function blocks(...parts: Uint8Array[]): Uint8Array {
  return concat(...parts.flatMap((p) => [u32(p.length), p]))
}

/** A value's canonical text, signed with `signWith`. */
export function signText(value: { [key: string]: Json }, signWith: (signed: Uint8Array) => Uint8Array): Signed {
  const text = canonical(value)
  const signed = signedBytes(utf8(text), new Uint8Array(0))
  const signature = signWith(signed)
  return { value, text, signature, signed, bytes: concat(signed, u32(signature.length), signature) }
}

/**
 * Signed text read off the wire: three blocks, the text UTF-8 and canonical and an object, the
 * middle block empty, a signature. Its fields are its kind's to check, and its signature too, against
 * the key its fields name. Throws HostError `canonical` or `shape`.
 */
export function readSigned(bytes: Uint8Array): Signed {
  const [textBytes, middle, signature] = readBlocks(bytes, 3) as [Uint8Array, Uint8Array, Uint8Array]
  if (middle.length) fail('shape', 'signed text has no locked bytes')
  if (!signature.length) fail('shape', 'no signature')
  let text: string
  let value: Json
  try {
    text = fromUtf8(textBytes)
    value = parseCanonical(text)
  } catch (err) {
    return fail('canonical', (err as Error).message)
  }
  if (value === null || typeof value !== 'object' || Array.isArray(value)) fail('shape', 'signed text is an object')
  return { value, text, signature: new Uint8Array(signature), signed: signedBytes(textBytes, middle), bytes: new Uint8Array(bytes) }
}

/** The canonical text of a page row's host block, or of an outside text, parsed; throws HostError `canonical`. */
export function parseText(bytes: Uint8Array): { text: string; value: Json } {
  try {
    const text = fromUtf8(bytes)
    return { text, value: parseCanonical(text) }
  } catch (err) {
    return fail('canonical', (err as Error).message)
  }
}
