// The recipe's one rule: a secret and a text give a new secret. HKDF-SHA512, over Web Crypto, makes
// every key. A proof cannot carry HKDF, so there a text enters as its hash, `textHash`. None of
// the texts is secret. Each says what it derives, so no result can be turned into another. A text's
// bytes are part of every result made with it: changing one gives other ids and keys.

import { sha256 } from '@noble/hashes/sha2.js'

/**
 * The recipe's texts. A label, a name or an id is used exactly as given, joined with nothing
 * between, and always comes last, so none can spell another text. No text carries a version: a
 * later change takes a new text.
 */
export const TEXT = {
  /** From the seed: the proof secret, the only secret a proof takes. */
  proof: 'forest/proof',
  /** From the proof secret: a profile's id (SHA-256) and proof number (Poseidon). The empty label gives one like any other. */
  profile: (label: string) => `forest/profile/${label}`,
  /** From the proof secret: the person's number at a verifier (Poseidon). */
  verifier: (name: string) => `forest/verifier/${name}`,
  /** From the seed: a main key's secret. */
  main: (label: string) => `forest/main/${label}`,
  /** From the seed: a site key's secret, by the site's origin. */
  site: (origin: string) => `forest/site/${origin}`,
  /** From a main key's secret: the main key. */
  mainKey: 'main',
  /** From a main key's secret: an access key's secret. */
  access: (id: string) => `access/${id}`,
  /** From a main key's secret: a knock key's secret, by its count. */
  knock: (count: number) => `knock/${count}`,
  /** From a main key's secret: a folder key, by its count. */
  folder: (count: number) => `folder/${count}`,
  /** From an access key's secret: its signing key. */
  sign: 'sign',
  /** From an access key's secret: its small signing key. */
  small: 'small',
  /** From an access key's secret: its encryption key. */
  encrypt: 'encrypt',
} as const

/** The seed is 32 bytes, and so is every secret the recipe passes on. */
export const SEED_LENGTH = 32

/** A text's hash is 24 bytes: with the 31 of the proof secret, one SHA-256 block. */
export const TEXT_HASH_LENGTH = 24

/**
 * HKDF-SHA512 (RFC 5869) with an empty salt: extract from `secret`, then expand with the text's
 * UTF-8 bytes as info to `length` bytes. Web Crypto, unchanged.
 */
export async function hkdf(secret: Uint8Array, text: string, length: number): Promise<Uint8Array> {
  assertText('a text', text)
  const key = await crypto.subtle.importKey('raw', copy(secret), 'HKDF', false, ['deriveBits'])
  const bits = await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-512', salt: new Uint8Array(0), info: utf8(text) }, key, length * 8)
  return new Uint8Array(bits)
}

/** A text as a proof takes it: the first 24 bytes of the SHA-256 of its UTF-8 bytes. */
export function textHash(text: string): Uint8Array {
  assertText('a text', text)
  return sha256(utf8(text)).subarray(0, TEXT_HASH_LENGTH)
}

export function utf8(text: string): Uint8Array<ArrayBuffer> {
  return new TextEncoder().encode(text)
}

/** A copy in its own plain ArrayBuffer, the shape Web Crypto's types accept. */
export function copy(view: Uint8Array): Uint8Array<ArrayBuffer> {
  return new Uint8Array(view)
}

export function concat(...parts: Uint8Array[]): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0))
  let at = 0
  for (const p of parts) {
    out.set(p, at)
    at += p.length
  }
  return out
}

/** Bytes as the number they spell, big-endian. */
export function toNumber(bytes: Uint8Array): bigint {
  let n = 0n
  for (const b of bytes) n = (n << 8n) | BigInt(b)
  return n
}

/** A number as `length` bytes, big-endian. */
export function toBytes(value: bigint, length: number): Uint8Array<ArrayBuffer> {
  if (value < 0n || value >> BigInt(length * 8) !== 0n) throw new RangeError(`a number of at most ${length} bytes`)
  const out = new Uint8Array(length)
  for (let i = length - 1, n = value; i >= 0; i--, n >>= 8n) out[i] = Number(n & 0xffn)
  return out
}

export function assertBytes(name: string, value: unknown, length: number): asserts value is Uint8Array {
  if (!(value instanceof Uint8Array) || value.length !== length) {
    throw new Error(`${name} must be ${length} bytes`)
  }
}

/**
 * Text that has one UTF-8 spelling. A string with a lone surrogate has none: the encoder would
 * swap it for U+FFFD, and two different strings would give one key.
 */
export function assertText(name: string, value: unknown): asserts value is string {
  if (typeof value !== 'string' || new TextDecoder().decode(utf8(value)) !== value) {
    throw new Error(`${name} must be text`)
  }
}
