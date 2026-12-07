// The verifier key and its signatures, against a second implementation: zk-kit's EdDSA-Poseidon,
// whose equation circomlib's EdDSAPoseidonVerifier checks inside both proofs. A key has one
// spelling, and names a point of the prime-order subgroup.

import assert from 'node:assert/strict'
import { test } from 'node:test'
import { edwards } from '@noble/curves/abstract/edwards.js'
import { hex } from '@scure/base'
import { derivePublicKey, packPublicKey, packSignature as zkPackSignature, signMessage, unpackPublicKey, verifySignature } from '@zk-kit/eddsa-poseidon'
import { BN254_R } from '@foundationforest/keys'
import { SUBGROUP_ORDER, checkNumber, packSignature, pointOf, signNumber, unpackSignature, verifierKey } from '../src/key.ts'
import { checkSignature, factsNumber, signPerson } from '../src/index.ts'
import { hashNumber, signedNumber } from '../src/signature.ts'
import { base64url, verifier } from './fixtures.ts'

const P = BN254_R
/** A key's spelling from its packed number, as zk-kit packs a point: y little-endian, x's sign on top. */
const spell = (packed: bigint) => hex.encode(Uint8Array.from({ length: 32 }, (_, i) => Number((packed >> BigInt(8 * i)) & 0xffn)))

test("a verifier key: its scalar is the secret's lowest 250 bits, and its spelling is zk-kit's packing in lowercase hex", () => {
  const secret = Uint8Array.from({ length: 32 }, (_, i) => 0xff - i)
  const key = verifierKey(secret)
  assert.equal(key.scalar, BigInt('0x' + hex.encode(secret)) & ((1n << 250n) - 1n))
  assert.match(key.key, /^[0-9a-f]{64}$/)
  assert.equal(key.key, spell(packPublicKey(key.point)))
  assert.deepEqual(unpackPublicKey(packPublicKey(key.point)), key.point)
  assert.deepEqual(pointOf(key.key), key.point)
  assert.throws(() => verifierKey(new Uint8Array(31)), /32 bytes/)
  assert.throws(() => verifierKey(new Uint8Array(32)), /no scalar/)
})

test('a key in any other spelling, or naming any point but one of the prime-order subgroup, is refused', () => {
  const Curve = edwards({ p: P, n: SUBGROUP_ORDER, h: 8n, a: 168700n, d: 168696n, Gx: verifier.point[0], Gy: verifier.point[1] })
  // A point on the curve outside the subgroup: found by y, then its x, then checked by noble.
  let outside: [bigint, bigint] | undefined
  for (let y = 2n; !outside; y++) {
    const x2 = Curve.Fp.div(Curve.Fp.sub(1n, y * y), Curve.Fp.sub(168700n, Curve.Fp.mul(168696n, y * y)))
    try {
      const x = Curve.Fp.sqrt(x2)
      if (!Curve.fromAffine({ x, y }).isTorsionFree()) outside = [x, y]
    } catch {}
  }
  const yOnly = (y: bigint, sign = 0n) => spell(y | (sign << 255n))
  for (const [what, key] of [
    ['upper case', verifier.key.toUpperCase()],
    ['31 bytes', verifier.key.slice(2)],
    ['33 bytes', verifier.key + '00'],
    ['not hex', 'z' + verifier.key.slice(1)],
    ['the identity', yOnly(1n)],
    ['the identity, with the sign bit: a second spelling', yOnly(1n, 1n)],
    ['the point of order 2', yOnly(P - 1n)],
    ['y not below p', yOnly(P)],
    ['a point outside the subgroup', spell(packPublicKey(outside))],
    ['not a key at all', 5],
  ] as const) {
    assert.throws(() => pointOf(key), /verifier key/, what)
  }
  // A y with no x on the curve, whatever the sign.
  let off = 2n
  for (; ; off++) {
    try {
      Curve.Fp.sqrt(Curve.Fp.div(Curve.Fp.sub(1n, off * off), Curve.Fp.sub(168700n, Curve.Fp.mul(168696n, off * off))))
    } catch {
      break
    }
  }
  assert.throws(() => pointOf(yOnly(off)), /verifier key/, 'off the curve')
})

test("its signatures check by zk-kit's own check, and pack as zk-kit packs them", () => {
  const message = 1234567890123456789n
  const signature = signNumber(verifier, message)
  assert.equal(verifySignature(message, signature, verifier.point), true)
  assert.equal(checkNumber(verifier.point, message, signature), true)
  assert.deepEqual(signNumber(verifier, message), signature, 'the same message, the same signature')
  const bytes = packSignature(signature)
  assert.deepEqual(bytes, Uint8Array.from(zkPackSignature(signature)))
  assert.deepEqual(unpackSignature(bytes), signature)
  assert.equal(checkNumber(verifier.point, message + 1n, signature), false)
  assert.equal(checkNumber(verifier.point, message, { ...signature, S: signature.S + SUBGROUP_ORDER }), false, 'S plus l')
  const raised = bytes.slice()
  raised.set(Uint8Array.from({ length: 32 }, (_, i) => Number(((signature.S + SUBGROUP_ORDER) >> BigInt(8 * i)) & 0xffn)), 32)
  assert.equal(unpackSignature(raised), null, 'S plus l, packed')
  assert.equal(unpackSignature(bytes.subarray(1)), null, '63 bytes')
})

test('a signature made by another library that signs the same equation checks here', () => {
  // zk-kit derives its key from its secret its own way; the key it gives is what that verifier publishes.
  const secret = new Uint8Array(32).fill(5)
  const point = derivePublicKey(secret)
  const key = spell(packPublicKey(point))
  const statement = { name: 'zk-kit.example', number: 42n, facts: factsNumber([]) }
  const signed = signMessage(secret, signedNumber(hashNumber(`forest/verifier/${statement.name}`), statement.number, statement.facts))
  const json = { key, name: statement.name, number: '42', facts: String(statement.facts), signature: base64url(Uint8Array.from(zkPackSignature(signed))) }
  assert.equal(checkSignature(json), true)
  // And ours, for the same statement under our key, is another signature that checks.
  assert.equal(checkSignature(signPerson(verifier, statement)), true)
})
