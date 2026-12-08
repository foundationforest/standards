// Small byte helpers shared by every module. Encodings come from @scure/base, unchanged.

import { base58, base64urlnopad, hex } from '@scure/base'

export const utf8 = (text: string): Uint8Array => new TextEncoder().encode(text)

/** UTF-8 back to text, strictly: bytes that are not UTF-8 throw, and a byte order mark stays, so a text that has one is not canonical. */
export const fromUtf8 = (bytes: Uint8Array): string => new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes)

export function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0))
  let at = 0
  for (const p of parts) {
    out.set(p, at)
    at += p.length
  }
  return out
}

/** A length in front: 4 bytes, big-endian. */
export function u32(n: number): Uint8Array {
  if (!Number.isSafeInteger(n) || n < 0 || n > 0xffffffff) throw new RangeError('a length is 0 to 2^32 - 1')
  return Uint8Array.of(n >>> 24, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff)
}

/** The 4-byte big-endian length at `at`. */
export function readU32(bytes: Uint8Array, at: number): number {
  return ((bytes[at]! << 24) >>> 0) + (bytes[at + 1]! << 16) + (bytes[at + 2]! << 8) + bytes[at + 3]!
}

/**
 * Bytes from base64url without padding, in their one spelling: decoding and encoding again must give
 * the same text, `length` bytes when given. Anything else is null.
 */
export function bytesOf(text: unknown, length?: number): Uint8Array | null {
  if (typeof text !== 'string' || !/^[A-Za-z0-9_-]*$/.test(text)) return null
  try {
    const bytes = base64urlnopad.decode(text)
    if (base64urlnopad.encode(bytes) !== text || (length !== undefined && bytes.length !== length)) return null
    return bytes
  } catch {
    return null
  }
}

/** 32 bytes from base58, in their one spelling: a folder id, or an id a package built on hosts spells the same way. Anything else is null. */
export function idBytesOf(text: unknown): Uint8Array | null {
  if (typeof text !== 'string' || text.length < 32 || text.length > 44) return null
  try {
    const bytes = base58.decode(text)
    return bytes.length === 32 && base58.encode(bytes) === text ? bytes : null
  } catch {
    return null
  }
}

export { base58, base64urlnopad as b64u, hex }
