// Every value in vectors.json, for the seed 00 01 … 1f, recomputed without the library: HKDF,
// SHA-256, ECDSA and AES-GCM by Node's own, P-384's arithmetic and HPKE's key schedule by hand, and
// the post-quantum keys by @noble/post-quantum called directly. Then what the library must refuse.

import assert from 'node:assert/strict'
import { createCipheriv, createECDH, createHash, createPublicKey, hkdfSync, randomBytes, verify as nodeVerify } from 'node:crypto'
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { after, test } from 'node:test'
import { ml_kem1024_p384 } from '@noble/post-quantum/hybrid.js'
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js'
import { slh_dsa_sha2_256f } from '@noble/post-quantum/slh-dsa.js'
import { base58, hex } from '@scure/base'
import { poseidon2 } from 'poseidon-lite/poseidon2'
import {
  BN254_R,
  SLOT_LENGTH,
  TEXT,
  WORD_COUNT,
  accessKey,
  accessKeyFrom,
  check,
  checkMain,
  checkSmall,
  exportWords,
  fingerprintOf,
  folderKey,
  hkdf,
  importWords,
  knockKey,
  knockKeyFrom,
  lock,
  lockWith,
  mainKey,
  newAccessKeyId,
  newKey,
  newSeed,
  open,
  openWith,
  profileId,
  profileIdBytes,
  proofNumber,
  proofSecret,
  sign,
  signMain,
  signSmall,
  siteKey,
  siteKeyIdOf,
  textHash,
  verifierNumber,
} from '../src/index.ts'
import { aesOpen, keySchedule } from './hpke.ts'

const vectors = JSON.parse(readFileSync(new URL('./vectors.json', import.meta.url), 'utf8'))
const seed = hex.decode(vectors.seed)
const otherSeed = new Uint8Array(32).fill(7)
const message = hex.decode(vectors.message)
const [tutor, student, profilesFolder] = vectors.profiles

const utf8 = (text: string) => new TextEncoder().encode(text)
const sha256 = (...parts: Uint8Array[]) => new Uint8Array(parts.reduce((h, p) => h.update(p), createHash('sha256')).digest())
const sha512 = (bytes: Uint8Array) => new Uint8Array(createHash('sha512').update(bytes).digest())
const number = (bytes: Uint8Array) => BigInt('0x' + hex.encode(bytes))
const join = (...parts: Uint8Array[]) => Uint8Array.from(parts.flatMap((p) => [...p]))
// HKDF-SHA512 from a second implementation, Node's: an empty salt, the text as info.
const derive = (secret: Uint8Array, text: string, length: number) => new Uint8Array(hkdfSync('sha512', secret, new Uint8Array(0), utf8(text), length))
// A text's hash: the first 24 bytes of its SHA-256.
const hashOf = (text: string) => sha256(utf8(text)).subarray(0, 24)

// P-384's order, from FIPS 186-5 by way of SP 800-186, 3.2.1.4.
const P384_ORDER = 0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973n
// 56 bytes to a P-384 key, FIPS 186-5 A.2.1, and its public point by Node's own curve.
function p384(bytes: Uint8Array): { key: Uint8Array; publicKey: Uint8Array } {
  const key = hex.decode(((number(bytes) % (P384_ORDER - 1n)) + 1n).toString(16).padStart(96, '0'))
  const ecdh = createECDH('secp384r1')
  ecdh.setPrivateKey(key)
  return { key, publicKey: new Uint8Array(ecdh.getPublicKey()) }
}
// ECDSA on P-384 with SHA-384, checked by Node's own: the point wrapped as the key Node reads.
function ecdsaChecks(point: Uint8Array, bytes: Uint8Array, signature: Uint8Array, encoding: 'der' | 'ieee-p1363'): boolean {
  const key = createPublicKey({ key: Buffer.concat([hex.decode('3076301006072a8648ce3d020106052b81040022036200'), point]), format: 'der', type: 'spki' })
  return nodeVerify('sha384', bytes, { key, dsaEncoding: encoding }, signature)
}
// RFC 10073's message representative for an empty context.
const representative = (bytes: Uint8Array) => join(utf8('CompositeAlgorithmSignatures2025'), utf8('COMPSIG-MLDSA87-ECDSA-P384-SHA512'), Uint8Array.of(0), sha512(bytes))
const LABEL = utf8('COMPSIG-MLDSA87-ECDSA-P384-SHA512')

// An access key's parts, recomputed from the main key's secret and its id.
const accessParts = (mainSecret: Uint8Array, id: string) => partsOf(derive(mainSecret, `access/${id}`, 32))
// The keys an access key's secret gives; a site key's secret gives them the same way.
function partsOf(secret: Uint8Array) {
  const signBytes = derive(secret, 'sign', 88)
  const mlDsa = ml_dsa87.keygen(signBytes.subarray(0, 32))
  const ecdsa = p384(signBytes.subarray(32))
  const small = p384(derive(secret, 'small', 56))
  const encryptionSeed = derive(secret, 'encrypt', 32)
  return { secret, mlDsa, ecdsa, small, encryptionSeed, signing: join(mlDsa.publicKey, ecdsa.publicKey), encryption: ml_kem1024_p384.keygen(encryptionSeed).publicKey }
}

test('the seed is 32 random bytes, and 24 words spell it', () => {
  assert.equal(newSeed().length, 32)
  assert.notDeepEqual(newSeed(), newSeed())
  assert.equal(exportWords(seed), vectors.words)
  assert.equal(vectors.words.split(' ').length, WORD_COUNT)
  assert.deepEqual(importWords(vectors.words), seed)
  assert.deepEqual(importWords(`  ${vectors.words.toUpperCase().replaceAll(' ', '\n')} `), seed, 'case and spacing are forgiven')
  const words = vectors.words.split(' ')
  assert.throws(() => importWords(words.slice(1).join(' ')), /expected 24 words/)
  assert.throws(() => importWords([...words.slice(0, 23), 'abandon'].join(' ')), /not seed words/)
  assert.throws(() => exportWords(seed.subarray(1)), /seed must be 32 bytes/)
})

test('HKDF-SHA512 with an empty salt, the text as info', async () => {
  for (const [text, length] of [['forest/proof', 31], ['forest/main/tutoring/tutor', 32], ['main', 96], ['', 255]] as const) {
    assert.deepEqual(await hkdf(seed, text, length), derive(seed, text, length))
  }
})

test('the proof secret: HKDF of the seed with forest/proof, 31 bytes', async () => {
  const secret = await proofSecret(seed)
  assert.equal(hex.encode(secret), vectors.proofSecret)
  assert.deepEqual(secret, derive(seed, 'forest/proof', 31))
  assert.ok(number(secret) < BN254_R, 'a number a proof takes as it is')
  assert.notDeepEqual(await proofSecret(otherSeed), secret)
  await assert.rejects(proofSecret(seed.subarray(1)), /seed must be 32 bytes/)
})

test("a text's hash: the first 24 bytes of the SHA-256 of its UTF-8 bytes", () => {
  for (const p of vectors.profiles) {
    assert.equal(p.text, `forest/profile/${p.label}`)
    assert.equal(TEXT.profile(p.label), p.text)
    assert.equal(hex.encode(textHash(p.text)), p.textHash)
    assert.deepEqual(textHash(p.text), hashOf(p.text))
  }
  assert.deepEqual(textHash('forest/profile/ñ'), sha256(Uint8Array.of(...utf8('forest/profile/'), 0xc3, 0xb1)).subarray(0, 24), 'UTF-8')
  assert.throws(() => textHash('forest/profile/\ud800'), /must be text/, 'a lone surrogate has no UTF-8 spelling')
})

test('a profile id: SHA-256 of the proof secret and the text hash, in base58', async () => {
  const secret = derive(seed, 'forest/proof', 31)
  for (const p of vectors.profiles) {
    const bytes = sha256(secret, hashOf(`forest/profile/${p.label}`))
    assert.equal(secret.length + hashOf(p.text).length, 55, 'one SHA-256 block')
    assert.equal(await profileId(seed, p.label), p.id)
    assert.equal(base58.encode(bytes), p.id)
    assert.deepEqual(profileIdBytes(p.id), bytes)
  }
  assert.equal(new Set(vectors.profiles.map((p: { id: string }) => p.id)).size, 3, 'one per label')
  assert.notEqual(await profileId(otherSeed, tutor.label), tutor.id, 'and per seed')
  assert.notEqual(await profileId(seed, 'Tutoring/Tutor'), tutor.id, 'a label is used exactly as given')
  assert.equal(profilesFolder.label, '', "the empty label is the Profiles folder's")
  assert.throws(() => profileIdBytes(tutor.id.slice(1)), /32 bytes in base58/)
  assert.throws(() => profileIdBytes(tutor.id + '0'), 'base58 has no 0')
  await assert.rejects(profileId(seed, 'tutoring/\udfff'), /must be text/)
})

test('a proof number and a number at a verifier: Poseidon of the proof secret and the text hash', async () => {
  const secret = number(derive(seed, 'forest/proof', 31))
  for (const p of vectors.profiles) {
    assert.equal((await proofNumber(seed, p.label)).toString(), p.proofNumber)
    assert.equal(poseidon2([secret, number(hashOf(p.text))]).toString(), p.proofNumber)
  }
  for (const v of vectors.verifiers) {
    assert.equal(v.text, `forest/verifier/${v.name}`)
    assert.equal(hex.encode(hashOf(v.text)), v.textHash)
    assert.equal((await verifierNumber(seed, v.name)).toString(), v.number)
    assert.equal(poseidon2([secret, number(hashOf(v.text))]).toString(), v.number)
    assert.ok(BigInt(v.number) < BN254_R)
  }
  const all = [...vectors.profiles.map((p: { proofNumber: string }) => p.proofNumber), ...vectors.verifiers.map((v: { number: string }) => v.number)]
  assert.equal(new Set(all).size, all.length, 'each its own')
  assert.notEqual((await verifierNumber(otherSeed, vectors.verifiers[0].name)).toString(), vectors.verifiers[0].number)
  // A profile's label and a verifier's name never give the same text.
  assert.notEqual(await proofNumber(seed, 'x'), await verifierNumber(seed, 'x'))
})

test('a main key: SLH-DSA-SHA2-256f from the seed and the label', async () => {
  for (const p of vectors.profiles) {
    const secret = derive(seed, `forest/main/${p.label}`, 32)
    const made = slh_dsa_sha2_256f.keygen(derive(secret, 'main', 96))
    const main = await mainKey(seed, p.label)
    assert.equal(hex.encode(main.secret), p.mainSecret)
    assert.deepEqual(main.secret, secret)
    assert.equal(hex.encode(main.publicKey), p.mainPublicKey)
    assert.deepEqual(main.publicKey, made.publicKey)
    assert.deepEqual(main.secretKey, made.secretKey)
    assert.equal(main.publicKey.length, 64)
    assert.equal(hex.encode(main.fingerprint), p.fingerprint)
    assert.deepEqual(main.fingerprint, sha256(made.publicKey))
    assert.deepEqual(fingerprintOf(main.publicKey), main.fingerprint)
  }
  assert.equal(new Set(vectors.profiles.map((p: { mainPublicKey: string }) => p.mainPublicKey)).size, 3)
  assert.notDeepEqual((await mainKey(otherSeed, tutor.label)).publicKey, hex.decode(tutor.mainPublicKey))
  assert.throws(() => fingerprintOf(new Uint8Array(63)), /64 bytes/)
})

test("a main key's signature: the bytes as they are, no added randomness, 49,856 bytes", async () => {
  const main = await mainKey(seed, tutor.label)
  const signature = signMain(main, message)
  assert.equal(signature.length, 49_856)
  assert.equal(hex.encode(sha256(signature)), tutor.mainSignatureSha256)
  assert.deepEqual(signMain(main, message), signature, 'the same bytes, the same signature')
  // @noble/post-quantum called directly: an empty context is its default.
  assert.equal(slh_dsa_sha2_256f.verify(signature, message, hex.decode(tutor.mainPublicKey)), true)
  assert.equal(checkMain(main.publicKey, message, signature), true)
  assert.equal(checkMain(main.publicKey, utf8('hellp'), signature), false)
  assert.equal(checkMain(hex.decode(student.mainPublicKey), message, signature), false)
  const changed = signature.slice()
  changed[100]! ^= 1
  assert.equal(checkMain(main.publicKey, message, changed), false)
  assert.equal(checkMain(main.publicKey, message, signature.subarray(1)), false)
  assert.equal(checkMain(main.publicKey.subarray(1), message, signature), false)
})

test('an access key: one secret from the main key and its id, and three keys from it', async () => {
  const mainSecret = hex.decode(tutor.mainSecret)
  for (const v of vectors.accessKeys) {
    const key = await accessKey(mainSecret, v.id)
    const want = accessParts(mainSecret, v.id)
    assert.equal(hex.encode(key.secret), v.secret)
    assert.deepEqual(key.secret, want.secret)
    assert.equal(key.signing.length, 2689)
    assert.deepEqual(key.signing, want.signing, "ML-DSA-87's public key, then the P-384 point")
    assert.equal(hex.encode(sha256(key.signing)), v.signingSha256)
    assert.equal(key.small.length, 97)
    assert.equal(hex.encode(key.small), v.small)
    assert.deepEqual(key.small, want.small.publicKey)
    assert.equal(key.encryption.length, 1665)
    assert.deepEqual(key.encryption, want.encryption)
    assert.equal(hex.encode(sha256(key.encryption)), v.encryptionSha256)
    assert.notDeepEqual(want.small.key, want.ecdsa.key, 'the small key is its own')
    // Whoever holds the secret makes the same keys, without the main key.
    const held = await accessKeyFrom(key.secret)
    assert.deepEqual([held.signing, held.small, held.encryption], [key.signing, key.small, key.encryption])
  }
  assert.notEqual(vectors.accessKeys[0].secret, vectors.accessKeys[1].secret)
  assert.notEqual((await accessKey(hex.decode(student.mainSecret), vectors.accessKeys[0].id)).secret, vectors.accessKeys[0].secret, 'another profile, another key')
  assert.match(newAccessKeyId(), /^[0-9a-f]{32}$/)
  assert.notEqual(newAccessKeyId(), newAccessKeyId())
  for (const bad of ['000102030405060708090A0B0C0D0E0F', '00', '000102030405060708090a0b0c0d0e0f00', '../02030405060708090a0b0c0d0e0f']) {
    await assert.rejects(accessKey(mainSecret, bad), /32 lower-case hex characters/)
  }
  await assert.rejects(accessKey(mainSecret.subarray(1), vectors.accessKeys[0].id), /32 bytes/)
  await assert.rejects(accessKeyFrom(new Uint8Array(31)), /32 bytes/)
})

test('a knock key and a folder key: each from the main key and a count, with no step between', async () => {
  const mainSecret = hex.decode(tutor.mainSecret)
  for (const v of vectors.knockKeys) {
    const secret = derive(mainSecret, `knock/${v.count}`, 32)
    const key = await knockKey(mainSecret, v.count)
    assert.equal(TEXT.knock(v.count), `knock/${v.count}`)
    assert.equal(hex.encode(key.secret), v.secret)
    assert.deepEqual(key.secret, secret)
    // The secret is the hybrid KEM's seed itself, made as an access key's `encrypt` bytes are.
    assert.deepEqual(key.encryption, ml_kem1024_p384.keygen(secret).publicKey)
    assert.equal(key.encryption.length, 1665)
    assert.equal(hex.encode(sha256(key.encryption)), v.encryptionSha256)
    assert.deepEqual((await knockKeyFrom(key.secret)).encryption, key.encryption, 'whoever holds the secret makes the key')
  }
  for (const v of vectors.folderKeys) {
    assert.equal(TEXT.folder(v.count), `folder/${v.count}`)
    assert.equal(hex.encode(await folderKey(mainSecret, v.count)), v.key)
    assert.deepEqual(await folderKey(mainSecret, v.count), derive(mainSecret, `folder/${v.count}`, 32))
  }
  const all = [...vectors.knockKeys.map((k: { secret: string }) => k.secret), ...vectors.folderKeys.map((k: { key: string }) => k.key), ...vectors.accessKeys.map((k: { secret: string }) => k.secret)]
  assert.equal(new Set(all).size, all.length, 'each its own')
  assert.notDeepEqual(await folderKey(hex.decode(student.mainSecret), 1), hex.decode(vectors.folderKeys[0].key), 'another profile, another key')
  for (const bad of [0, -1, 1.5, Number.MAX_SAFE_INTEGER + 1, NaN]) {
    await assert.rejects(knockKey(mainSecret, bad), /a count is a whole number from 1/)
    await assert.rejects(folderKey(mainSecret, bad), /a count is a whole number from 1/)
  }
  await assert.rejects(knockKeyFrom(new Uint8Array(31)), /32 bytes/)
  // open() takes a knock key as it takes an access key: one lock to both, each opens it.
  const knock = await knockKey(mainSecret, 1)
  const access = await accessKey(mainSecret, vectors.accessKeys[0].id)
  const locked = await lock([knock.encryption, access.encryption], message)
  assert.deepEqual(await open(knock, locked), message)
  assert.deepEqual(await open(access, locked), message)
  // And with a folder key: AES-256-GCM, opened by Node.
  const key = await folderKey(mainSecret, 1)
  const withKey = await lockWith(key, message)
  assert.deepEqual(aesOpen(key, withKey.subarray(0, 12), withKey.subarray(12)), message)
})

test('a site key: from the seed and the origin, made as an access key is, named by its signing key', async () => {
  for (const v of vectors.sites) {
    const key = await siteKey(seed, v.origin)
    const want = partsOf(derive(seed, `forest/site/${v.origin}`, 32))
    assert.equal(TEXT.site(v.origin), `forest/site/${v.origin}`)
    assert.equal(hex.encode(key.secret), v.secret)
    assert.deepEqual(key.secret, want.secret)
    assert.deepEqual([key.signing, key.small, key.encryption], [want.signing, want.small.publicKey, want.encryption])
    assert.equal(hex.encode(sha256(key.signing)), v.signingSha256)
    assert.equal(key.id, base58.encode(sha256(want.signing)), 'the SHA-256 of its signing key, in base58')
    assert.equal(key.id, v.id)
    assert.equal(siteKeyIdOf(key.signing), v.id)
    assert.ok(check(key.signing, message, sign(key, message)), 'it signs as an access key does')
  }
  assert.notEqual(vectors.sites[0].id, vectors.sites[1].id, 'another site, another key')
  assert.notEqual((await siteKey(otherSeed, vectors.sites[0].origin)).id, vectors.sites[0].id, 'another seed, another key')
  const all = [...vectors.sites.map((k: { secret: string }) => k.secret), ...vectors.accessKeys.map((k: { secret: string }) => k.secret), ...vectors.knockKeys.map((k: { secret: string }) => k.secret), ...vectors.folderKeys.map((k: { key: string }) => k.key)]
  assert.equal(new Set(all).size, all.length, 'each its own')
  // The origin as URL.origin spells it, and nothing else: one site never gets two keys.
  for (const bad of ['https://Host.example', 'https://host.example/', 'https://host.example/x', 'https://host.example:443', 'https://bücher.example', 'host.example', 'null', '']) {
    await assert.rejects(siteKey(seed, bad), /a site is an origin/)
  }
  await assert.rejects(siteKey(seed.subarray(1), vectors.sites[0].origin), /32 bytes/)
  assert.throws(() => siteKeyIdOf(new Uint8Array(2688)), /2689 bytes/)
})

test('a full signature: Composite ML-DSA with an empty context, both keys required', async () => {
  const mainSecret = hex.decode(tutor.mainSecret)
  const [a, b] = await Promise.all(vectors.accessKeys.map((v: { id: string }) => accessKey(mainSecret, v.id)))
  const v = vectors.accessKeys[0]
  const want = accessParts(mainSecret, v.id)
  const signature = sign(a, message)
  assert.equal(signature.length, v.fullSignatureBytes)
  assert.equal(hex.encode(sha256(signature)), v.fullSignatureSha256)
  assert.deepEqual(sign(a, message), signature, 'no added randomness')
  // Its two parts, each checked apart from the library: ML-DSA-87 over the RFC's representative
  // with the RFC's label as context, then ECDSA in DER over the same bytes, by Node's own.
  const m = representative(message)
  assert.equal(ml_dsa87.verify(signature.subarray(0, 4627), m, want.mlDsa.publicKey, { context: LABEL }), true)
  assert.equal(ecdsaChecks(want.ecdsa.publicKey, m, signature.subarray(4627), 'der'), true)
  assert.equal(check(a.signing, message, signature), true)
  assert.equal(check(a.signing, utf8('hellp'), signature), false)
  assert.equal(check(b.signing, message, signature), false)
  // One part alone is not enough: each from the right key, with the other from another key.
  const other = sign(b, message)
  assert.equal(check(a.signing, message, join(signature.subarray(0, 4627), other.subarray(4627))), false, 'ECDSA by another key')
  assert.equal(check(a.signing, message, join(other.subarray(0, 4627), signature.subarray(4627))), false, 'ML-DSA by another key')
  assert.equal(check(a.signing, message, signature.subarray(0, 4627)), false, 'ML-DSA alone')
  assert.equal(check(a.signing, message, join(signature, Uint8Array.of(0))), false, 'a byte after it')
  assert.equal(check(a.signing.subarray(1), message, signature), false)
  // The small key signs nothing a full signature takes.
  assert.equal(check(join(a.signing.subarray(0, 2592), a.small), message, signature), false)
})

test('a small signature: ECDSA on P-384 with SHA-384, 96 bytes, by the small key', async () => {
  const mainSecret = hex.decode(tutor.mainSecret)
  const [a, b] = await Promise.all(vectors.accessKeys.map((v: { id: string }) => accessKey(mainSecret, v.id)))
  const v = vectors.accessKeys[0]
  const signature = signSmall(a, message)
  assert.equal(signature.length, 96)
  assert.equal(hex.encode(signature), v.smallSignature)
  assert.deepEqual(signSmall(a, message), signature, 'no added randomness')
  assert.equal(ecdsaChecks(accessParts(mainSecret, v.id).small.publicKey, message, signature, 'ieee-p1363'), true, 'r then s, by Node')
  assert.equal(checkSmall(a.small, message, signature), true)
  assert.equal(checkSmall(a.small, utf8('hellp'), signature), false)
  assert.equal(checkSmall(b.small, message, signature), false)
  assert.equal(checkSmall(a.signing.subarray(2592), message, signature), false, "not the full signature's P-384 key")
  assert.equal(checkSmall(a.small, message, signature.subarray(1)), false)
  assert.equal(checkSmall(a.small, message, new Uint8Array(96)), false)
  // A signature is not an id: r with the order less s is a second spelling that checks, made
  // without the key. ECDSA allows it, and so does RFC 10073's signature, which holds one.
  const s = P384_ORDER - number(signature.subarray(48))
  const second = join(signature.subarray(0, 48), hex.decode(s.toString(16).padStart(96, '0')))
  assert.notDeepEqual(second, signature)
  assert.equal(checkSmall(a.small, message, second), true)
})

test('locking with a key: AES-256-GCM, the nonce, then the locked bytes and their tag', async () => {
  const key = newKey()
  assert.equal(key.length, 32)
  const locked = await lockWith(key, message)
  assert.equal(locked.length, 12 + message.length + 16)
  assert.deepEqual(aesOpen(key, locked.subarray(0, 12), locked.subarray(12)), message, 'opened by Node')
  assert.deepEqual(await openWith(key, locked), message)
  assert.notDeepEqual(await lockWith(key, message), locked, 'a new nonce each time')
  // Locked by Node, opened by the library.
  const nonce = randomBytes(12)
  const c = createCipheriv('aes-256-gcm', key, nonce)
  const byNode = join(nonce, c.update(message), c.final(), c.getAuthTag())
  assert.deepEqual(await openWith(key, byNode), message)
  await assert.rejects(openWith(newKey(), locked), /does not open/)
  const changed = locked.slice()
  changed[14]! ^= 1
  await assert.rejects(openWith(key, changed), /does not open/)
  await assert.rejects(openWith(key, locked.subarray(0, 27)), /not something locked/)
  await assert.rejects(lockWith(key.subarray(1), message), /32 bytes/)
  assert.deepEqual(await openWith(key, await lockWith(key, new Uint8Array(0))), new Uint8Array(0))
})

test('locking to access keys: HPKE to each key, the content locked once', async () => {
  const mainSecret = hex.decode(tutor.mainSecret)
  const [a, b] = await Promise.all(vectors.accessKeys.map((v: { id: string }) => accessKey(mainSecret, v.id)))
  const stranger = await accessKeyFrom(new Uint8Array(32).fill(3))
  const locked = await lock([a.encryption, b.encryption], message)
  assert.equal(SLOT_LENGTH, 1713)
  assert.equal(locked.length, 2 + 2 * 1713 + 32 + 12 + message.length + 16)
  assert.deepEqual(locked.subarray(0, 2), Uint8Array.of(0, 2), 'how many keys')
  // Opened without the library, for each key: the hybrid KEM by @noble/post-quantum, HPKE's key
  // schedule by hand for KEM 0x0051, KDF 0x0003, AEAD 0x0002, and AES-GCM by Node.
  vectors.accessKeys.forEach((v: { id: string }, i: number) => {
    const slot = locked.subarray(2 + i * 1713, 2 + (i + 1) * 1713)
    const shared = ml_kem1024_p384.decapsulate(slot.subarray(0, 1665), accessParts(mainSecret, v.id).encryptionSeed)
    const { key, baseNonce } = keySchedule({ kem: 0x0051, kdf: 0x0003, aead: 0x0002, hash: 'sha512' }, shared, new Uint8Array(0))
    const fresh = aesOpen(key, baseNonce, slot.subarray(1665))
    assert.equal(fresh.length, 32)
    assert.deepEqual(sha256(fresh), locked.subarray(2 + 2 * 1713, 2 + 2 * 1713 + 32), "the fresh key's SHA-256")
    const body = locked.subarray(2 + 2 * 1713 + 32)
    assert.deepEqual(aesOpen(fresh, body.subarray(0, 12), body.subarray(12)), message)
  })
  assert.deepEqual(await open(a, locked), message)
  assert.deepEqual(await open(b, locked), message)
  await assert.rejects(open(stranger, locked), /not locked to this key/)
  for (const at of [5, 1700, 2 + 2 * 1713 + 3, locked.length - 20, locked.length - 1]) {
    const changed = locked.slice()
    changed[at]! ^= 1
    // A changed slot of a's leaves b's: what must never happen is other bytes coming out.
    for (const key of [a, b]) assert.deepEqual(await open(key, changed).catch(() => message), message)
  }
  const changed = locked.slice()
  changed[locked.length - 20]! ^= 1
  await assert.rejects(open(a, changed), /does not open/)
  await assert.rejects(open(a, locked.subarray(0, locked.length - 3)), /does not open/)
  await assert.rejects(open(a, Uint8Array.of(0, 0)), /not something locked/)
  await assert.rejects(open(a, locked.subarray(0, 2000)), /not something locked/)
  await assert.rejects(lock([], message), /between 1 and 65,535/)
  await assert.rejects(lock([a.encryption.subarray(1)], message), /1665 bytes/)
  assert.notDeepEqual(await lock([a.encryption], message), await lock([a.encryption], message), 'a fresh key each time')
})

test('one locked thing opens to the same bytes for every key, or to nothing', async () => {
  const a = await accessKeyFrom(new Uint8Array(32).fill(1))
  const b = await accessKeyFrom(new Uint8Array(32).fill(2))
  // Two honest locks of different content, then b's slot moved into a's: b would now be handed
  // another key than the one the content was locked with.
  const one = await lock([a.encryption, b.encryption], utf8('for a'))
  const two = await lock([a.encryption, b.encryption], utf8('for b'))
  const crossed = one.slice()
  crossed.set(two.subarray(2 + 1713, 2 + 2 * 1713), 2 + 1713)
  assert.deepEqual(await open(a, crossed), utf8('for a'))
  await assert.rejects(open(b, crossed), /not locked to this key/, "the other key's SHA-256 is not the one written")
})

test('the example in the README runs', async () => {
  const readme = readFileSync(new URL('../README.md', import.meta.url), 'utf8')
  const example = readme.slice(readme.indexOf('## Use it')).match(/```ts\n([\s\S]*?)```/)?.[1]
  assert.ok(example, 'Use it has an example')
  assert.ok(example.includes("from '@foundationforest/keys'"))
  // Run from here, on the source: the package's name is the only thing changed.
  mkdirSync(new URL('../build/', import.meta.url), { recursive: true })
  writeFileSync(new URL('../build/readme-example.ts', import.meta.url), example.replace("'@foundationforest/keys'", "'../src/index.ts'"))
  await import(new URL('../build/readme-example.ts', import.meta.url).href)
})

// snarkjs keeps its BN254 curve, and the curve's worker threads, alive in a global of
// ffjavascript's: stopping them lets this file's process end, so every result is reported.
after(() => (globalThis as { curve_bn128?: { terminate(): Promise<void> } }).curve_bn128?.terminate())
