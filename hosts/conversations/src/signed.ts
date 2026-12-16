// Signed text, and the outside texts conversations reads off the wire.
//
// Signed text is what an item holds inside its lock, and what a request to list or remove a folder's
// knocks is. It is framed as an entry with no locked bytes: the canonical text, an empty block, and
// the signature. So what is signed is what an entry with that text would sign (hosts' signedBytes),
// and one reader parses both. No kind's fields are another's (an entry has `path`, an item
// `address`, a request `request`), so a signature made for one never passes for another. A knock's
// inside is canonical text with no signature (knocks.ts).

import { type Json, blocks, canonical, fromUtf8, parseCanonical, readBlocks, signedBytes } from '@foundationforest/hosts'
import { fail } from './fail.ts'

/** Signed text, as made or read: its value, its text, its signature, what was signed, and its bytes. */
export type Signed = { value: { [key: string]: Json }; text: string; signature: Uint8Array; signed: Uint8Array; bytes: Uint8Array }

/** A value's canonical text, signed with `signWith`. */
export function signText(value: { [key: string]: Json }, signWith: (signed: Uint8Array) => Uint8Array): Signed {
  const text = canonical(value)
  const signed = signedBytes(new TextEncoder().encode(text), new Uint8Array(0))
  const signature = signWith(signed)
  const tail = blocks(signature)
  const bytes = new Uint8Array(signed.length + tail.length)
  bytes.set(signed)
  bytes.set(tail, signed.length)
  return { value, text, signature, signed, bytes }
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
  const { text, value } = parseText(textBytes)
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
