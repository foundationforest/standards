// Test helpers: real HTTP hosts on loopback ports, a clock tests can move, and a host's answers in short.

import assert from 'node:assert/strict'
import { ed25519 } from '@noble/curves/ed25519.js'
import { sha512 } from '@noble/hashes/sha2.js'
import { concat } from '../src/bytes.ts'
import type { Entry } from '../src/entry.ts'
import { TestHost } from '../src/test-host.ts'

export async function startHost(options: { now?: () => number; origin?: string } = {}): Promise<TestHost> {
  const host = new TestHost(options)
  await host.listen()
  return host
}

export class Clock {
  t: number
  constructor(t: number) {
    this.t = t
  }
  now = () => this.t
  advance(ms: number) {
    this.t += ms
    return this.t
  }
}

/** Give a host entries, as one request; each answer's error code, or 'ok'. */
export async function give(host: TestHost, ...entries: Entry[]): Promise<string[]> {
  return (await host.accept(concat(...entries.map((e) => e.bytes)))).map((r) => (r.ok ? 'ok' : r.error!))
}

/** Give a host entries, and require it takes each. */
export async function taken(host: TestHost, ...entries: Entry[]): Promise<void> {
  assert.deepEqual(await give(host, ...entries), entries.map(() => 'ok'))
}

// Ed25519's group order, and another signature by a key for the same bytes: RFC 8032's signing with
// a random nonce in place of the hashed one. Anyone with the key can make it, and it checks.
const L = 2n ** 252n + 27742317777372353535851937790883648493n
const littleEndian = (bytes: Uint8Array) => bytes.reduceRight((n, b) => (n << 8n) | BigInt(b), 0n)
export function signAgain(secret: Uint8Array, message: Uint8Array): Uint8Array {
  const { scalar, pointBytes } = ed25519.utils.getExtendedPublicKey(secret)
  const r = littleEndian(crypto.getRandomValues(new Uint8Array(64))) % L
  const R = ed25519.Point.BASE.multiply(r).toBytes()
  const k = littleEndian(sha512(concat(R, pointBytes, message))) % L
  const S = new Uint8Array(32)
  for (let i = 0, n = (r + k * scalar) % L; i < 32; i++, n >>= 8n) S[i] = Number(n & 0xffn)
  return concat(R, S)
}
