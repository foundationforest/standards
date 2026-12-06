// The library against vectors made by others (sources.json): RFC 10073's for the full signature,
// draft-ietf-hpke-pq's for the KEM locking uses, and NIST's for the FIPS functions the README
// names. Each shows the library's call is the function its source describes.

import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { p384 } from '@noble/curves/nist.js'
import { ml_kem1024_p384 } from '@noble/post-quantum/hybrid.js'
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js'
import { slh_dsa_sha2_256f } from '@noble/post-quantum/slh-dsa.js'
import { KEM_MLKEM1024_P384 } from '@panva/hpke-noble'
import { base64, hex } from '@scure/base'
import { AEAD_AES_256_GCM, CipherSuite, KDF_HKDF_SHA384 } from 'hpke'
import { check, checkMain, sign, signMain } from '../src/index.ts'
import { aesOpen, keySchedule } from './hpke.ts'

const sources = JSON.parse(readFileSync(new URL('./sources.json', import.meta.url), 'utf8'))
const sha256 = (bytes: Uint8Array) => createHash('sha256').update(bytes).digest('hex')

test("RFC 10073: its vector for id-MLDSA87-ECDSA-P384-SHA512 checks, and its key's signatures here do", () => {
  const v = sources.rfc10073
  const [m, pk, s, sWithContext] = [v.m, v.pk, v.s, v.sWithContext].map((x: string) => base64.decode(x)) as [Uint8Array, Uint8Array, Uint8Array, Uint8Array]
  assert.equal(pk.length, 2689)
  assert.equal(check(pk, m, s), true, 'the signature the RFC made with an empty context')
  assert.equal(check(pk, m, sWithContext), false, 'a signature with a context is not a full signature')
  // The RFC's private key, as the library holds one: ML-DSA's from its seed, and the P-384 key.
  const mlDsa = ml_dsa87.keygen(hex.decode(v.mlDsaSeed))
  const ecdsa = hex.decode(v.ecdsaKey)
  assert.deepEqual(Uint8Array.from([...mlDsa.publicKey, ...p384.getPublicKey(ecdsa, false)]), pk)
  const mine = sign({ private: { mlDsa: mlDsa.secretKey, ecdsa, small: ecdsa, encryption: ecdsa } }, m)
  assert.equal(check(pk, m, mine), true)
  // The RFC's own was made with added randomness, so the bytes differ; both check.
  assert.notDeepEqual(mine, s)
})

test('draft-ietf-hpke-pq: its vector for KEM 0x0051, MLKEM1024-P384, opens', async () => {
  const v = sources.hpke
  const [skRm, pkRm, enc, info] = [v.skRm, v.pkRm, v.enc, v.info].map((x: string) => hex.decode(x)) as [Uint8Array, Uint8Array, Uint8Array, Uint8Array]
  // The private key is the hybrid KEM's 32-byte seed: what an access key's encryption key is.
  assert.equal(skRm.length, 32)
  assert.deepEqual(ml_kem1024_p384.keygen(skRm).publicKey, pkRm)
  assert.equal(hex.encode(ml_kem1024_p384.decapsulate(enc, skRm)), v.sharedSecret)
  // By the packages the library uses, with the vector's KDF, 0x0002.
  const suite = new CipherSuite(KEM_MLKEM1024_P384, KDF_HKDF_SHA384, AEAD_AES_256_GCM)
  const recipient = await suite.SetupRecipient(await suite.DeserializePrivateKey(skRm, false), enc, { info })
  assert.equal(hex.encode(await recipient.Open(hex.decode(v.encryption.ct), hex.decode(v.encryption.aad))), v.encryption.pt)
  // By hand: the key schedule the tests check the library's locking against gives the vector's key.
  const { key, baseNonce } = keySchedule({ kem: 0x0051, kdf: 0x0002, aead: 0x0002, hash: 'sha384' }, hex.decode(v.sharedSecret), info)
  assert.equal(hex.encode(key), v.key)
  assert.equal(hex.encode(baseNonce), v.baseNonce)
  assert.equal(hex.encode(aesOpen(key, baseNonce, hex.decode(v.encryption.ct), hex.decode(v.encryption.aad))), v.encryption.pt)
})

test("FIPS 205: NIST's vectors for SLH-DSA-SHA2-256f, key making and signing with no added randomness", () => {
  const k = sources.fips205.keyGen
  // slh_keygen_internal(SK.seed, SK.prf, PK.seed): the 96 bytes the recipe gives, in that order.
  const made = slh_dsa_sha2_256f.keygen(hex.decode(k.skSeed + k.skPrf + k.pkSeed))
  assert.equal(hex.encode(made.publicKey), k.pk)
  assert.equal(hex.encode(made.secretKey), k.skSeed + k.skPrf + k.pk)
  // slh_sign, deterministic, with an empty context: the library's signMain.
  const s = sources.fips205.sigGen
  assert.equal(s.context, '')
  const signature = signMain({ secretKey: hex.decode(s.sk) }, hex.decode(s.message))
  assert.equal(sha256(signature), s.signatureSha256)
  assert.equal(checkMain(hex.decode(s.pk), hex.decode(s.message), signature), true)
})

test("FIPS 204: NIST's vector for ML-DSA-87, key making from a 32-byte seed", () => {
  const k = sources.fips204.keyGen
  const made = ml_dsa87.keygen(hex.decode(k.seed))
  assert.equal(sha256(made.publicKey), k.pkSha256)
  assert.equal(sha256(made.secretKey), k.skSha256)
})
