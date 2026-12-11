// The pinned answers in vectors.json: this library makes each, and each is recomputed here from its
// recipe with @noble/curves, @noble/hashes and poseidon-lite directly, none of this library's code:
// the key, the signing's text and signature, the bytes an index serves, each list's root, and the
// labels numbers.

import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { ed25519 } from '@noble/curves/ed25519.js'
import { sha256 } from '@noble/hashes/sha2.js'
import { base58, base64urlnopad, hex } from '@scure/base'
import { poseidon2 } from 'poseidon-lite/poseidon2'
import { poseidon3 } from 'poseidon-lite/poseidon3'
import { poseidon4 } from 'poseidon-lite/poseidon4'
import { poseidon5 } from 'poseidon-lite/poseidon5'
import { labelsNumber, slicesOf } from '../src/reports.ts'
import { REPORTS_LIST, TRUST_LIST, reportsBytes, trustBytes } from './fixtures.ts'

const V = JSON.parse(readFileSync(new URL('./vectors.json', import.meta.url), 'utf8'))
type Line = { profileId: string; numbers: number[] }

const u32 = (n: number) => Uint8Array.of(n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255)
const concat = (...parts: Uint8Array[]) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0))
  let at = 0
  for (const p of parts) out.set(p, (at += p.length) - p.length)
  return out
}
const block = (bytes: Uint8Array) => concat(u32(bytes.length), bytes)
const utf8 = (text: string) => new TextEncoder().encode(text)
const big = (bytes: Uint8Array) => BigInt('0x' + (hex.encode(bytes) || '0'))

/** A list's root from its recipe: sort by the lowest 252 bits, chain the leaves, fill a tree of depth 20 with 0s. */
function root(lines: Line[], width: number): bigint {
  const end = 1n << 252n
  const rows = lines.map((l) => ({ number: big(base58.decode(l.profileId)) % end, numbers: l.numbers.map(BigInt) })).sort((a, b) => (a.number < b.number ? -1 : 1))
  rows.unshift({ number: 0n, numbers: Array(width).fill(0n) })
  const hash = width === 1 ? poseidon3 : poseidon5
  let level = rows.map((r, i) => hash([r.number, rows[i + 1]?.number ?? end, ...r.numbers]))
  let zero = 0n
  for (let d = 0; d < 20; d++) {
    if (level.length % 2) level.push(zero)
    level = level.reduce<bigint[]>((up, _, i) => (i % 2 ? up : [...up, poseidon2([level[i]!, level[i + 1]!])]), [])
    zero = poseidon2([zero, zero])
  }
  return level[0]!
}

/** What an index serves: the signing's three blocks, then the lines' block. */
const served = (text: string, signature: Uint8Array, lines: Line[]) => {
  const body = concat(...lines.map((l) => concat(base58.decode(l.profileId), ...l.numbers.map(u32))))
  return concat(block(utf8(text)), block(new Uint8Array(0)), block(signature), block(body))
}

test('this library makes every answer in vectors.json', () => {
  assert.equal(REPORTS_LIST.key, V.key)
  assert.equal(REPORTS_LIST.root.toString(), V.reports.root)
  assert.equal(hex.encode(base64urlnopad.decode(REPORTS_LIST.signing)), V.reports.signing)
  assert.equal(hex.encode(reportsBytes()), V.reports.served)
  assert.deepEqual(slicesOf(V.reports.labels).map((s) => labelsNumber(s).toString()), V.reports.labelsNumbers)
  assert.equal(TRUST_LIST.root.toString(), V.trust.root)
  assert.equal(hex.encode(base64urlnopad.decode(TRUST_LIST.signing)), V.trust.signing)
  assert.equal(hex.encode(trustBytes()), V.trust.served)
})

test('the key, the signings and the served bytes, from RFC 8032 and RFC 8785 by hand', () => {
  const publicKey = ed25519.getPublicKey(hex.decode(V.indexSecret))
  assert.equal(hex.encode(publicKey), V.key)
  for (const [kind, text] of [
    ['reports', `{"reports":{"days":${V.days},"labels":${JSON.stringify(V.reports.labels)},"root":"${V.reports.root}"},"time":${V.time},"v":1}`],
    ['trust', `{"time":${V.time},"trust":{"days":${V.days},"root":"${V.trust.root}"},"v":1}`],
  ] as const) {
    const signing = hex.decode(V[kind].signing)
    const signedPart = concat(block(utf8(text)), block(new Uint8Array(0)))
    assert.deepEqual(signing.subarray(0, signedPart.length), signedPart, kind)
    const signature = signing.subarray(signedPart.length + 4)
    assert.deepEqual(signing.subarray(signedPart.length, signedPart.length + 4), u32(64))
    assert.equal(ed25519.verify(signature, signedPart, publicKey), true, kind)
    assert.deepEqual(signature, ed25519.sign(signedPart, hex.decode(V.indexSecret)), 'RFC 8032 signs one way')
    assert.equal(hex.encode(served(text, signature, V[kind].lines)), V[kind].served, kind)
  }
})

test('the roots and the labels numbers, from Poseidon by hand', () => {
  assert.equal(root(V.reports.lines, 1).toString(), V.reports.root)
  assert.equal(root(V.trust.lines, 3).toString(), V.trust.root)
  const labelHash = (label: string) => big(sha256(utf8(`forest/profile/${label}`)).subarray(0, 24))
  const labels: string[] = V.reports.labels
  const slices = [labels.slice(0, 4), labels.slice(4)]
  assert.deepEqual(slices.map((s) => poseidon4([...s.map(labelHash), 0n, 0n, 0n, 0n].slice(0, 4)).toString()), V.reports.labelsNumbers)
})
