// The verifier key: an EdDSA-Poseidon key on Baby Jubjub, the kind circomlib's
// EdDSAPoseidonVerifier checks inside a proof. Its math is the service key's of the old keys, carried
// here under its own names; their last version:
// https://github.com/foundationforest/standards/tree/116bc004ebf00fb79d2f2e7a6ba37c439a260afa/old/keys
//
// Its scalar is the lowest 250 bits of its 32 secret bytes read big-endian. Baby Jubjub's subgroup
// order l is above 2^250, so that number is already a scalar, with no reduction.
//
// The arithmetic is @noble/curves' twisted Edwards curves, given circomlib's parameters: a = 168700,
// d = 168696, over BN254's scalar field, with Base8 as the generator of the prime-order subgroup.
// Points are packed as circomlib and zk-kit pack them, by hand: y in 32 little-endian bytes, the
// top bit set when x is above (p - 1) / 2. A key is spelled as those 32 bytes in lowercase hex.

import { edwards } from '@noble/curves/abstract/edwards.js'
import { sha512 } from '@noble/hashes/sha2.js'
import { hex } from '@scure/base'
import { BN254_R } from '@foundationforest/keys'
import { poseidon5 } from 'poseidon-lite/poseidon5'

/** A point on Baby Jubjub, x then y. */
export type Point = [bigint, bigint]

/** An EdDSA-Poseidon signature on Baby Jubjub, as zk-kit and circomlib take it. */
export type EdDSASignature = { R8: Point; S: bigint }

/** Baby Jubjub's prime subgroup order, l. */
export const SUBGROUP_ORDER = 2736030358979909402780800718157159386076813972158567259200215660948447373041n
/** The generator of the prime-order subgroup, as circomlib's templates have it. */
const BASE8: Point = [
  5299619240641551281634865583518297030282874472190772894086521144482721001553n,
  16950150798460657717958625567821834550301663161624707787222815936182638968203n,
]
const A = 168700n
const D = 168696n
const P = BN254_R
const L = SUBGROUP_ORDER
const HALF = (P - 1n) / 2n

const Curve = edwards({ p: P, n: L, h: 8n, a: A, d: D, Gx: BASE8[0], Gy: BASE8[1] })
type CurvePoint = InstanceType<typeof Curve>
const Fp = Curve.Fp

/** A verifier key's secret is 32 bytes: random, or derived from the verifier's own secret. */
export const VERIFIER_SECRET_LENGTH = 32

/** A verifier's key. The secret and the scalar stay with the verifier; `key` is what it publishes. */
export type VerifierKey = {
  /** The 32 secret bytes. */
  secret: Uint8Array
  /** The scalar that signs: the lowest 250 bits of the secret bytes read big-endian. */
  scalar: bigint
  /** The public key, a point of the prime-order subgroup. */
  point: Point
  /** The public key as it is spelled everywhere: its 32 packed bytes in lowercase hex, 64 characters. */
  key: string
}

/** A verifier key, from its 32 secret bytes. */
export function verifierKey(secret: Uint8Array): VerifierKey {
  if (!(secret instanceof Uint8Array) || secret.length !== VERIFIER_SECRET_LENGTH) throw new Error(`a verifier key's secret is ${VERIFIER_SECRET_LENGTH} bytes`)
  const scalar = secret.reduce((v, b) => (v << 8n) | BigInt(b), 0n) & ((1n << 250n) - 1n)
  if (scalar === 0n) throw new Error("a verifier key's secret gives no scalar")
  const point = affine(Curve.BASE.multiply(scalar))
  return { secret, scalar, point, key: keyOf(point) }
}

/** A point's spelling as a key: its 32 packed bytes in lowercase hex. Refuses a point outside the prime-order subgroup. */
export function keyOf(point: Point): string {
  if (!subgroupPoint(point)) throw new Error('not a key: a point of the prime-order subgroup')
  return hex.encode(packPoint(point))
}

/** The point a key names. Throws for anything that is not one key's only spelling. */
export function pointOf(key: unknown): Point {
  if (typeof key !== 'string' || !/^[0-9a-f]{64}$/.test(key)) throw new Error('a verifier key is 32 bytes in lowercase hex')
  const point = unpackPoint(hex.decode(key))
  if (point === null || !subgroupPoint(point)) throw new Error('a verifier key names a point of the prime-order subgroup, other than the identity')
  return point
}

/** A point packed into 32 bytes: y little-endian, the top bit set when x is above (p - 1) / 2. */
function packPoint(point: Point): Uint8Array {
  const out = le32(point[1])
  if (point[0] > HALF) out[31]! |= 0x80
  return out
}

/** The point 32 packed bytes name, or null: on the curve, in its one spelling. Its subgroup is not checked here. */
function unpackPoint(bytes: Uint8Array): Point | null {
  if (bytes.length !== 32) return null
  const raw = bytes.slice()
  const negative = (raw[31]! & 0x80) !== 0
  raw[31]! &= 0x7f
  const y = fromLe(raw)
  if (y >= P) return null
  // a·x² + y² = 1 + d·x²·y², so x² = (1 - y²) / (a - d·y²).
  const y2 = Fp.sqr(y)
  const below = Fp.sub(A, Fp.mul(D, y2))
  if (Fp.is0(below)) return null
  let x: bigint
  try {
    x = Fp.sqrt(Fp.div(Fp.sub(1n, y2), below))
  } catch {
    return null
  }
  if (x > HALF !== negative) x = Fp.neg(x)
  if (x > HALF !== negative) return null // x = 0 with the sign bit set: a second spelling
  return [x, y]
}

/** A signature in 64 bytes: R8 packed, then S, 32 bytes little-endian, as zk-kit packs it. */
export function packSignature(signature: EdDSASignature): Uint8Array {
  const out = new Uint8Array(64)
  out.set(packPoint(signature.R8), 0)
  out.set(le32(signature.S), 32)
  return out
}

/**
 * A signature from its 64 bytes, or null: R8 a point on the curve in its one spelling, and S below
 * l. That R8 is in the prime-order subgroup the check's equation itself demands.
 */
export function unpackSignature(bytes: Uint8Array): EdDSASignature | null {
  if (!(bytes instanceof Uint8Array) || bytes.length !== 64) return null
  const R8 = unpackPoint(bytes.subarray(0, 32))
  const S = fromLe(bytes.subarray(32))
  if (R8 === null || S >= L) return null
  return { R8, S }
}

/**
 * Sign a number below BN254's order. The nonce is SHA-512 of the scalar and the message, so the
 * same message always gets the same signature and no two messages share a nonce.
 * `S = r + 8·hm·scalar mod l`, so `S·Base8 = R8 + 8·hm·A`, the equation zk-kit and circomlib check.
 */
export function signNumber(verifier: Pick<VerifierKey, 'scalar'>, message: bigint): EdDSASignature {
  const { scalar } = verifier
  if (typeof scalar !== 'bigint' || scalar <= 0n || scalar >= 1n << 250n) throw new RangeError('a scalar is from 1 to 2^250 - 1')
  if (typeof message !== 'bigint' || message < 0n || message >= P) throw new RangeError("a message is below BN254's order")
  const [ax, ay] = affine(Curve.BASE.multiply(scalar))
  const r = fromLe(sha512(concat(le32(scalar), le32(message)))) % L
  const R8 = affine(Curve.BASE.multiply(r))
  const hm = poseidon5([R8[0], R8[1], ax, ay, message])
  return { R8, S: (r + ((8n * hm) % L) * scalar) % L }
}

/**
 * Does this signature hold for this message under this key? The key must be a point of the
 * prime-order subgroup, R8 a point on the curve, S below l, and `S·Base8 = R8 + 8·hm·A`. Both sides
 * but R8 are in the subgroup, so the equation holds only when R8 is too.
 */
export function checkNumber(key: Point, message: bigint, signature: EdDSASignature): boolean {
  try {
    if (typeof message !== 'bigint' || message < 0n || message >= P) return false
    const { R8, S } = signature
    if (typeof S !== 'bigint' || S < 0n || S >= L) return false
    const a = subgroupPoint(key)
    const r = curvePoint(R8)
    if (!a || !r) return false
    const hm = poseidon5([R8[0], R8[1], key[0], key[1], message])
    return Curve.BASE.multiplyUnsafe(S).equals(r.add(a.multiplyUnsafe((8n * hm) % L)))
  } catch {
    return false
  }
}

/** The point, if it is on the curve. */
function curvePoint(point: Point): CurvePoint | null {
  if (!Array.isArray(point) || point.length !== 2 || !point.every((n) => typeof n === 'bigint' && n >= 0n && n < P)) return null
  try {
    const p = Curve.fromAffine({ x: point[0], y: point[1] })
    p.assertValidity()
    return p
  } catch {
    return null
  }
}

/** The point, if it is on the curve and in the prime-order subgroup, other than the identity. */
function subgroupPoint(point: Point): CurvePoint | null {
  const p = curvePoint(point)
  return p && !p.is0() && p.isTorsionFree() ? p : null
}

function affine(p: CurvePoint): Point {
  const { x, y } = p.toAffine()
  return [x, y]
}

function le32(value: bigint): Uint8Array {
  const out = new Uint8Array(32)
  let v = value
  for (let i = 0; i < 32; i++) {
    out[i] = Number(v & 0xffn)
    v >>= 8n
  }
  return out
}

function fromLe(bytes: Uint8Array): bigint {
  return bytes.reduceRight((v, b) => (v << 8n) | BigInt(b), 0n)
}

function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0))
  let at = 0
  for (const p of parts) {
    out.set(p, at)
    at += p.length
  }
  return out
}
