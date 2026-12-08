// The library against vectors made by others (sources.json): RFC 8032's for signatures, the 12
// edge cases of "Taming the many EdDSAs" for the check rule, NIST's for the FIPS functions the
// README names, X-Wing's own, and draft-ietf-hpke-pq's for the KEM locking uses. Each shows the
// library's call is the function its source describes.

import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { ed25519 } from '@noble/curves/ed25519.js'
import { ml_kem768_x25519 } from '@noble/post-quantum/hybrid.js'
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js'
import { slh_dsa_sha2_128f } from '@noble/post-quantum/slh-dsa.js'
import { AEAD_ChaCha20Poly1305, KDF_HKDF_SHA256, KEM_MLKEM768_X25519 } from '@panva/hpke-noble'
import { hex } from '@scure/base'
import { CipherSuite } from 'hpke'
import { check, checkMain, knockKeyFrom, sign, signMain } from '../src/index.ts'
import { chachaOpen, keySchedule } from './hpke.ts'

const sources = JSON.parse(readFileSync(new URL('./sources.json', import.meta.url), 'utf8'))
const sha256 = (bytes: Uint8Array) => createHash('sha256').update(bytes).digest('hex')
const sha512 = (bytes: Uint8Array) => new Uint8Array(createHash('sha512').update(bytes).digest())
const littleEndian = (bytes: Uint8Array) => BigInt('0x' + (hex.encode(Uint8Array.from(bytes).reverse()) || '0'))
const join = (...parts: Uint8Array[]) => Uint8Array.from(parts.flatMap((p) => [...p]))

// The check rule written out from its four lines, with noble's curve for the point arithmetic
// only: decoding, the canonical tests, the order test, the hash and the equation are here.
const P = 2n ** 255n - 19n
const L = 2n ** 252n + 27742317777372353535851937790883648493n
const mod = (a: bigint) => ((a % P) + P) % P
const power = (base: bigint, exponent: bigint) => {
  let out = 1n
  for (let b = mod(base), e = exponent; e > 0n; e >>= 1n, b = mod(b * b)) if (e & 1n) out = mod(out * b)
  return out
}
const D = mod(-121665n * power(121666n, P - 2n))
type Point = InstanceType<typeof ed25519.Point>
// RFC 8032, 5.1.3, refusing what is not canonical: y at or above p, and x = 0 with its sign bit set.
// With yBelowP false, a y at or above p is taken as y - p instead, to show that part's work alone.
function decode(bytes: Uint8Array, yBelowP = true): Point | null {
  const sign = bytes[31]! >> 7
  let y = littleEndian(bytes) & (2n ** 255n - 1n)
  if (y >= P && yBelowP) return null
  if (y >= P) y -= P
  const u = mod(y * y - 1n)
  const v = mod(D * y * y + 1n)
  let x = mod(u * power(v, 3n) * power(u * power(v, 7n), (P - 5n) / 8n))
  if (mod(v * x * x) === mod(-u)) x = mod(x * power(2n, (P - 1n) / 4n))
  else if (mod(v * x * x) !== u) return null
  if (x === 0n && sign === 1) return null
  if (Number(x & 1n) !== sign) x = mod(-x)
  return ed25519.Point.fromAffine({ x, y })
}
const eight = (point: Point) => point.double().double().double()
function rule(publicKey: Uint8Array, bytes: Uint8Array, signature: Uint8Array, yBelowP = true): boolean {
  const A = decode(publicKey, yBelowP)
  const R = decode(signature.subarray(0, 32), yBelowP)
  const S = littleEndian(signature.subarray(32))
  if (!A || !R || S >= L || eight(A).is0()) return false
  const k = littleEndian(sha512(join(signature.subarray(0, 32), publicKey, bytes))) % L
  return eight(ed25519.Point.BASE.multiplyUnsafe(S)).equals(eight(R.add(A.multiplyUnsafe(k))))
}

test("RFC 8032: its Ed25519 vectors, signed and checked as the library does", () => {
  for (const t of sources.rfc8032.tests) {
    const [secretKey, publicKey, message, signature] = [t.secretKey, t.publicKey, t.message, t.signature].map((x: string) => hex.decode(x)) as [Uint8Array, Uint8Array, Uint8Array, Uint8Array]
    // The library's access key holds RFC 8032's private key: what its `sign` bytes are.
    assert.equal(hex.encode(ed25519.getPublicKey(secretKey)), t.publicKey, t.test)
    assert.equal(hex.encode(sign({ private: { signing: secretKey, encryption: new Uint8Array(32) } }, message)), t.signature, t.test)
    assert.equal(check(publicKey, message, signature), true, t.test)
    assert.equal(rule(publicKey, message, signature), true, t.test)
  }
})

test('the check rule: the 12 edge cases, each with its result under the rule, as the library and the written rule give it', async () => {
  for (const c of sources.speccheck.cases) {
    const [message, publicKey, signature] = [c.message, c.publicKey, c.signature].map((x: string) => hex.decode(x)) as [Uint8Array, Uint8Array, Uint8Array]
    assert.equal(check(publicKey, message, signature), c.checks, `case ${c.case}: ${c.why}`)
    assert.equal(rule(publicKey, message, signature), c.checks, `case ${c.case}, the rule by hand`)
  }
  // Web Crypto, here Node's, disagrees with the rule on 5 of them (README, Signatures).
  const differ: number[] = []
  for (const c of sources.speccheck.cases) {
    const [message, publicKey, signature] = [c.message, c.publicKey, c.signature].map((x: string) => hex.decode(x)) as [Uint8Array<ArrayBuffer>, Uint8Array<ArrayBuffer>, Uint8Array<ArrayBuffer>]
    let checks = false
    try {
      const key = await crypto.subtle.importKey('raw', publicKey, { name: 'Ed25519' }, false, ['verify'])
      checks = await crypto.subtle.verify('Ed25519', key, signature, message)
    } catch {}
    if (checks !== c.checks) differ.push(c.case)
  }
  assert.deepEqual(differ, [0, 1, 4, 5, 11])
})

test('the check rule: R written with y at or above p is refused, by that part of the rule alone', () => {
  // R is the identity, a point on the curve, written with y = p + 1 instead of 1, and S is made so
  // that the equation holds. A is RFC 8032's first key, so every other part holds too.
  const t = sources.rfc8032.tests[0]
  const [secretKey, publicKey, message] = [t.secretKey, t.publicKey, t.message].map((x: string) => hex.decode(x)) as [Uint8Array, Uint8Array, Uint8Array]
  const R = hex.decode('ee' + 'ff'.repeat(30) + '7f')
  assert.equal(littleEndian(R), P + 1n)
  const k = littleEndian(sha512(join(R, publicKey, message))) % L
  const S = new Uint8Array(32)
  for (let i = 0, n = (k * ed25519.utils.getExtendedPublicKey(secretKey).scalar) % L; i < 32; i++, n >>= 8n) S[i] = Number(n & 0xffn)
  const signature = join(R, S)
  assert.equal(rule(publicKey, message, signature, false), true, 'the rule without "y below p" takes it')
  assert.equal(rule(publicKey, message, signature), false, 'the rule refuses it')
  assert.equal(check(publicKey, message, signature), false, 'and so does the library')
})

test('the check rule: the library and the written rule agree on every change to a good signature', () => {
  const t = sources.rfc8032.tests[2]
  const [publicKey, message, signature] = [t.publicKey, t.message, t.signature].map((x: string) => hex.decode(x)) as [Uint8Array, Uint8Array, Uint8Array]
  for (let at = 0; at < 64; at++) {
    for (const bit of [0x01, 0x80]) {
      const changed = signature.slice()
      changed[at]! ^= bit
      assert.equal(check(publicKey, message, changed), rule(publicKey, message, changed), `byte ${at}, bit ${bit}`)
    }
  }
  for (let at = 0; at < 32; at++) {
    const changed = publicKey.slice()
    changed[at]! ^= 0x80
    assert.equal(check(changed, message, signature), rule(changed, message, signature), `key byte ${at}`)
  }
})

test("FIPS 205: NIST's vectors for SLH-DSA-SHA2-128f, key making and signing with no added randomness", () => {
  const k = sources.fips205.keyGen
  // slh_keygen_internal(SK.seed, SK.prf, PK.seed): the 48 bytes the recipe gives, in that order.
  const made = slh_dsa_sha2_128f.keygen(hex.decode(k.skSeed + k.skPrf + k.pkSeed))
  assert.equal(hex.encode(made.publicKey), k.pk)
  assert.equal(hex.encode(made.secretKey), k.skSeed + k.skPrf + k.pk)
  // slh_sign, deterministic, with an empty context: the library's signMain.
  const s = sources.fips205.sigGen
  assert.equal(s.context, '')
  const signature = signMain({ secretKey: hex.decode(s.sk) }, hex.decode(s.message))
  assert.equal(sha256(signature), s.signatureSha256)
  assert.equal(checkMain(hex.decode(s.pk), hex.decode(s.message), signature), true)
})

test("FIPS 203: NIST's vectors for ML-KEM-768, the half of X-Wing that is post-quantum", () => {
  const k = sources.fips203.keyGen
  const made = ml_kem768.keygen(hex.decode(k.d + k.z))
  assert.equal(sha256(made.publicKey), k.ekSha256)
  assert.equal(sha256(made.secretKey), k.dkSha256)
  const e = sources.fips203.encapsulation
  const { cipherText, sharedSecret } = ml_kem768.encapsulate(hex.decode(e.ek), hex.decode(e.m))
  assert.equal(sha256(cipherText), e.cSha256)
  assert.equal(hex.encode(sharedSecret), e.k)
})

test("X-Wing: its own vector, and the library's knock key from the same 32 bytes", async () => {
  const v = sources.xwing
  const seed = hex.decode(v.seed)
  assert.equal(hex.encode(ml_kem768_x25519.keygen(seed).publicKey), v.pk)
  // A knock key's secret, like an access key's `encrypt` bytes, is such a seed.
  assert.equal(hex.encode((await knockKeyFrom(seed)).encryption), v.pk)
  const { cipherText, sharedSecret } = ml_kem768_x25519.encapsulate(hex.decode(v.pk), hex.decode(v.eseed))
  assert.equal(hex.encode(cipherText), v.ct)
  assert.equal(hex.encode(sharedSecret), v.ss)
  assert.equal(hex.encode(ml_kem768_x25519.decapsulate(hex.decode(v.ct), seed)), v.ss)
})

test('draft-ietf-hpke-pq: its vector for KEM 0x647a, MLKEM768-X25519, opens', async () => {
  const v = sources.hpke
  const [skRm, pkRm, enc, info] = [v.skRm, v.pkRm, v.enc, v.info].map((x: string) => hex.decode(x)) as [Uint8Array, Uint8Array, Uint8Array, Uint8Array]
  // The private key is X-Wing's 32-byte seed: what an access key's encryption key is made from.
  assert.equal(skRm.length, 32)
  assert.deepEqual(ml_kem768_x25519.keygen(skRm).publicKey, pkRm)
  assert.equal(hex.encode(ml_kem768_x25519.decapsulate(enc, skRm)), v.sharedSecret)
  // By the packages the library uses, with the vector's KDF and AEAD.
  const suite = new CipherSuite(KEM_MLKEM768_X25519, KDF_HKDF_SHA256, AEAD_ChaCha20Poly1305)
  const recipient = await suite.SetupRecipient(await suite.DeserializePrivateKey(skRm, false), enc, { info })
  assert.equal(hex.encode(await recipient.Open(hex.decode(v.encryption.ct), hex.decode(v.encryption.aad))), v.encryption.pt)
  // By hand: the key schedule the tests check the library's locking against gives the vector's key.
  const { key, baseNonce } = keySchedule({ kem: 0x647a, kdf: 0x0001, aead: 0x0003, hash: 'sha256' }, hex.decode(v.sharedSecret), info)
  assert.equal(hex.encode(key), v.key)
  assert.equal(hex.encode(baseNonce), v.baseNonce)
  assert.equal(hex.encode(chachaOpen(key, baseNonce, hex.decode(v.encryption.ct), hex.decode(v.encryption.aad))), v.encryption.pt)
})
