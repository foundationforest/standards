// What the tests import: hosts, as an app imports it (from its dist/), conversations' own sources,
// and the few byte helpers hosts keeps to itself.

export * from '@foundationforest/hosts'
export * from '../src/index.ts'
export { base58, base64urlnopad as b64u, hex } from '@scure/base'

export const utf8 = (text: string): Uint8Array => new TextEncoder().encode(text)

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
export const u32 = (n: number): Uint8Array => Uint8Array.of(n >>> 24, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff)
