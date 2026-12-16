// Blocks. Everything on the wire is blocks, each its length in 4 bytes, big-endian, then its bytes:
// an entry is three. A package built on hosts (hosts/conversations/) frames its own units the same way, and
// reads them with these.

import { concat, readU32, u32 } from './bytes.ts'
import { fail } from './fail.ts'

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
