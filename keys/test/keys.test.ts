// Every value in vectors.json, for the seed 00 01 … 1f, recomputed without the library: HKDF,
// SHA-256, Ed25519 and AES-GCM by Node's own, HPKE's key schedule by hand, and the post-quantum
// keys by @noble/post-quantum called directly. Then what the library must refuse.

import assert from 'node:assert/strict'
import { createCipheriv, createHash, createPrivateKey, createPublicKey, hkdfSync, randomBytes, sign as nodeSign, verify as nodeVerify } from 'node:crypto'
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { test } from 'node:test'
import { ed25519 } from '@noble/curves/ed25519.js'
import { ml_kem768_x25519 } from '@noble/post-quantum/hybrid.js'
import { slh_dsa_sha2_128f } from '@noble/post-quantum/slh-dsa.js'
import { base58, hex } from '@scure/base'
import { poseidon2 } from 'poseidon-lite/poseidon2'
import {
  BN254_R,
  ENCAPSULATION_LENGTH,
  SLOT_LENGTH,
  TEXT,
  WORD_COUNT,
  accessKey,
  accessKeyFrom,
  check,
  checkMain,
  exportWords,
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
  profileIdNumber,
  proofSecret,
  sign,
  signMain,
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
const sha512 = (...parts: Uint8Array[]) => new Uint8Array(parts.reduce((h, p) => h.update(p), createHash('sha512')).digest())
const number = (bytes: Uint8Array) => BigInt('0x' + (hex.encode(bytes) || '0'))
const bytes32 = (n: bigint) => hex.decode(n.toString(16).padStart(64, '0'))
const littleEndian = (bytes: Uint8Array) => number(Uint8Array.from(bytes).reverse())
const join = (...parts: Uint8Array[]) => Uint8Array.from(parts.flatMap((p) => [...p]))
// HKDF-SHA512 from a second implementation, Node's: an empty salt, the text as info.
const derive = (secret: Uint8Array, text: string, length: number) => new Uint8Array(hkdfSync('sha512', secret, new Uint8Array(0), utf8(text), length))
// A text's hash: the first 24 bytes of its SHA-256.
const hashOf = (text: string) => sha256(utf8(text)).subarray(0, 24)
// Ed25519's L, the order of its base point (RFC 8032, 5.1).
const L = 2n ** 252n + 27742317777372353535851937790883648493n

// Ed25519 by Node's own: RFC 8032's 32-byte private key wrapped as the PKCS #8 Node reads.
const nodeKey = (secret: Uint8Array) => createPrivateKey({ key: Buffer.concat([hex.decode('302e020100300506032b657004220420'), secret]), format: 'der', type: 'pkcs8' })
const nodePublicKey = (secret: Uint8Array) => new Uint8Array(createPublicKey(nodeKey(secret)).export({ format: 'der', type: 'spki' })).subarray(12)
const nodeChecks = (publicKey: Uint8Array, bytes: Uint8Array, signature: Uint8Array) =>
  nodeVerify(null, bytes, createPublicKey({ key: Buffer.concat([hex.decode('302a300506032b6570032100'), publicKey]), format: 'der', type: 'spki' }), signature)

// An access key's parts, recomputed from the main key's secret and its id.
function accessParts(mainSecret: Uint8Array, id: string) {
  const secret = derive(mainSecret, `access/${id}`, 32)
  const signingSecret = derive(secret, 'sign', 32)
  const encryptionSecret = derive(secret, 'encrypt', 32)
  return { secret, signingSecret, encryptionSecret, signing: nodePublicKey(signingSecret), encryption: ml_kem768_x25519.keygen(encryptionSecret).publicKey }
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
  for (const [text, length] of [['forest/proof', 31], ['forest/main/tutoring/tutor', 32], ['main', 48], ['', 255]] as const) {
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

test('a profile id: Poseidon of the proof secret and the text hash, its 32 bytes in base58', async () => {
  const secret = number(derive(seed, 'forest/proof', 31))
  for (const p of vectors.profiles) {
    const n = poseidon2([secret, number(hashOf(p.text))])
    assert.equal(n.toString(), p.number)
    assert.equal(base58.encode(bytes32(n)), p.id)
    assert.equal(await profileId(seed, p.label), p.id)
    assert.equal(profileIdNumber(p.id), n)
  }
  assert.equal(new Set(vectors.profiles.map((p: { id: string }) => p.id)).size, 3, 'one per label')
  assert.notEqual(await profileId(otherSeed, tutor.label), tutor.id, 'and per seed')
  assert.notEqual(await profileId(seed, 'Tutoring/Tutor'), tutor.id, 'a label is used exactly as given')
  assert.equal(profilesFolder.label, '', "the empty label is the Profiles folder's")
  await assert.rejects(profileId(seed, 'tutoring/\udfff'), /must be text/)
})

test('a profile id has one spelling: 32 bytes in base58, a number below BN254_R', () => {
  // A small number keeps its leading zero bytes, which base58 writes as 1s.
  assert.equal(profileIdNumber(base58.encode(bytes32(5n))), 5n)
  assert.equal(profileIdNumber(base58.encode(bytes32(BN254_R - 1n))), BN254_R - 1n)
  const refused = [
    base58.encode(Uint8Array.of(5)), // the same number in fewer bytes
    base58.encode(bytes32(BN254_R)), // at the field's order
    base58.encode(bytes32(2n ** 256n - 1n)),
    '1' + tutor.id, // 33 bytes
    tutor.id + '0', // base58 has no 0
    ` ${tutor.id}`,
    '',
    7 as unknown as string,
  ]
  for (const id of refused) assert.throws(() => profileIdNumber(id), /32 bytes in base58, a number below BN254_R/, String(id))
})

test("a number at a verifier: Poseidon of the proof secret and the text hash of the verifier's name", async () => {
  const secret = number(derive(seed, 'forest/proof', 31))
  for (const v of vectors.verifiers) {
    assert.equal(v.text, `forest/verifier/${v.name}`)
    assert.equal(hex.encode(hashOf(v.text)), v.textHash)
    assert.equal((await verifierNumber(seed, v.name)).toString(), v.number)
    assert.equal(poseidon2([secret, number(hashOf(v.text))]).toString(), v.number)
    assert.ok(BigInt(v.number) < BN254_R)
  }
  const all = [...vectors.profiles.map((p: { number: string }) => p.number), ...vectors.verifiers.map((v: { number: string }) => v.number)]
  assert.equal(new Set(all).size, all.length, 'each its own')
  assert.notEqual((await verifierNumber(otherSeed, vectors.verifiers[0].name)).toString(), vectors.verifiers[0].number)
  // A profile's label and a verifier's name never give the same text.
  assert.notEqual(profileIdNumber(await profileId(seed, 'x')), await verifierNumber(seed, 'x'))
})

test('a main key: SLH-DSA-SHA2-128f from the seed and the label', async () => {
  for (const p of vectors.profiles) {
    const secret = derive(seed, `forest/main/${p.label}`, 32)
    const made = slh_dsa_sha2_128f.keygen(derive(secret, 'main', 48))
    const main = await mainKey(seed, p.label)
    assert.equal(hex.encode(main.secret), p.mainSecret)
    assert.deepEqual(main.secret, secret)
    assert.equal(hex.encode(main.publicKey), p.mainPublicKey)
    assert.deepEqual(main.publicKey, made.publicKey)
    assert.deepEqual(main.secretKey, made.secretKey)
    assert.equal(main.publicKey.length, 32)
  }
  assert.equal(new Set(vectors.profiles.map((p: { mainPublicKey: string }) => p.mainPublicKey)).size, 3)
  assert.notDeepEqual((await mainKey(otherSeed, tutor.label)).publicKey, hex.decode(tutor.mainPublicKey))
})

test("a main key's signature: the bytes as they are, no added randomness, 17,088 bytes", async () => {
  const main = await mainKey(seed, tutor.label)
  const signature = signMain(main, message)
  assert.equal(signature.length, 17_088)
  assert.equal(hex.encode(sha256(signature)), tutor.mainSignatureSha256)
  assert.deepEqual(signMain(main, message), signature, 'the same bytes, the same signature')
  // @noble/post-quantum called directly: an empty context is its default.
  assert.equal(slh_dsa_sha2_128f.verify(signature, message, hex.decode(tutor.mainPublicKey)), true)
  assert.equal(checkMain(main.publicKey, message, signature), true)
  assert.equal(checkMain(main.publicKey, utf8('hellp'), signature), false)
  assert.equal(checkMain(hex.decode(student.mainPublicKey), message, signature), false)
  const changed = signature.slice()
  changed[100]! ^= 1
  assert.equal(checkMain(main.publicKey, message, changed), false)
  assert.equal(checkMain(main.publicKey, message, signature.subarray(1)), false)
  assert.equal(checkMain(main.publicKey.subarray(1), message, signature), false)
})

test('an access key: one secret from the main key and its id, and two keys from it', async () => {
  const mainSecret = hex.decode(tutor.mainSecret)
  for (const v of vectors.accessKeys) {
    const key = await accessKey(mainSecret, v.id)
    const want = accessParts(mainSecret, v.id)
    assert.equal(hex.encode(key.secret), v.secret)
    assert.deepEqual(key.secret, want.secret)
    assert.equal(key.signing.length, 32)
    assert.equal(hex.encode(key.signing), v.signing)
    assert.deepEqual(key.signing, want.signing, "Ed25519's public key, by Node")
    assert.equal(key.encryption.length, 1216)
    assert.deepEqual(key.encryption, want.encryption)
    assert.equal(hex.encode(sha256(key.encryption)), v.encryptionSha256)
    assert.deepEqual(key.private, { signing: want.signingSecret, encryption: want.encryptionSecret })
    // Whoever holds the secret makes the same keys, without the main key.
    const held = await accessKeyFrom(key.secret)
    assert.deepEqual([held.signing, held.encryption], [key.signing, key.encryption])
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
  const given = hex.decode(vectors.accessKeys[0].secret)
  const held = await accessKeyFrom(given)
  given.fill(0)
  assert.equal(hex.encode(held.secret), vectors.accessKeys[0].secret, 'the key keeps its own copy of the secret')
})

test('a knock key and a folder key: each from the main key and a count, with no step between', async () => {
  const mainSecret = hex.decode(tutor.mainSecret)
  for (const v of vectors.knockKeys) {
    const secret = derive(mainSecret, `knock/${v.count}`, 32)
    const key = await knockKey(mainSecret, v.count)
    assert.equal(TEXT.knock(v.count), `knock/${v.count}`)
    assert.equal(hex.encode(key.secret), v.secret)
    assert.deepEqual(key.secret, secret)
    // The secret is X-Wing's private key itself, made into a key pair as an access key's `encrypt` bytes are.
    assert.deepEqual(key.encryption, ml_kem768_x25519.keygen(secret).publicKey)
    assert.equal(key.encryption.length, 1216)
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
  const given = hex.decode(vectors.knockKeys[0].secret)
  const made = await knockKeyFrom(given)
  given.fill(0)
  assert.equal(hex.encode(made.secret), vectors.knockKeys[0].secret, 'the key keeps its own copy of the secret')
  assert.equal(hex.encode(made.private.encryption), vectors.knockKeys[0].secret)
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

test('a signature: Ed25519 on the bytes as they are, 64 bytes, made and checked as Node does', async () => {
  const mainSecret = hex.decode(tutor.mainSecret)
  const [a, b] = await Promise.all(vectors.accessKeys.map((v: { id: string }) => accessKey(mainSecret, v.id)))
  vectors.accessKeys.forEach((v: { id: string; signature: string }, i: number) => {
    const key = [a, b][i]!
    const signature = sign(key, message)
    assert.equal(signature.length, 64)
    assert.equal(hex.encode(signature), v.signature)
    assert.deepEqual(signature, new Uint8Array(nodeSign(null, message, nodeKey(accessParts(mainSecret, v.id).signingSecret))), 'the same bytes from Node')
    assert.equal(nodeChecks(key.signing, message, signature), true)
  })
  const signature = sign(a, message)
  assert.deepEqual(sign(a, message), signature, 'the same bytes, the same signature')
  assert.equal(check(a.signing, message, signature), true)
  assert.equal(check(a.signing, utf8('hellp'), signature), false)
  assert.equal(check(b.signing, message, signature), false)
  const changed = signature.slice()
  changed[40]! ^= 1
  assert.equal(check(a.signing, message, changed), false)
  assert.equal(check(a.signing, message, signature.subarray(1)), false)
  assert.equal(check(a.signing, message, join(signature, Uint8Array.of(0))), false, 'a byte after it')
  assert.equal(check(a.signing.subarray(1), message, signature), false)
  // S with L added is the same number to the equation, and refused: S is below L.
  const withL = join(signature.subarray(0, 32), bytes32(littleEndian(signature.subarray(32)) + L).reverse())
  assert.equal(check(a.signing, message, withL), false)
  // A key of small order: the point at infinity, with R the same and S zero, checks any bytes under
  // the equation alone. A is not of small order, so it is refused.
  const identity = join(Uint8Array.of(1), new Uint8Array(31))
  assert.equal(ed25519.verify(join(identity, new Uint8Array(32)), message, identity, { zip215: true }), true, 'ZIP 215 takes it')
  assert.equal(check(identity, message, join(identity, new Uint8Array(32))), false)
})

test('a signature is not an id: the same key makes another for the same bytes, with another nonce', async () => {
  const key = await accessKey(hex.decode(tutor.mainSecret), vectors.accessKeys[0].id)
  // RFC 8032's signing with r chosen at random, not hashed from the key: anyone with the key can, and it checks.
  const { scalar, pointBytes } = ed25519.utils.getExtendedPublicKey(key.private.signing)
  const r = littleEndian(randomBytes(64)) % L
  const R = ed25519.Point.BASE.multiply(r).toBytes()
  const k = littleEndian(sha512(R, pointBytes, message)) % L
  const other = join(R, bytes32((r + k * scalar) % L).reverse())
  assert.notDeepEqual(other, sign(key, message))
  assert.equal(check(key.signing, message, other), true)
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
  assert.equal(ENCAPSULATION_LENGTH, 1120)
  assert.equal(SLOT_LENGTH, 1168)
  assert.equal(locked.length, 2 + 2 * 1168 + 32 + 12 + message.length + 16)
  assert.deepEqual(locked.subarray(0, 2), Uint8Array.of(0, 2), 'how many keys')
  // Opened without the library, for each key: X-Wing by @noble/post-quantum, HPKE's key schedule
  // by hand for KEM 0x647a, KDF 0x0003, AEAD 0x0002, and AES-GCM by Node.
  vectors.accessKeys.forEach((v: { id: string }, i: number) => {
    const slot = locked.subarray(2 + i * 1168, 2 + (i + 1) * 1168)
    const shared = ml_kem768_x25519.decapsulate(slot.subarray(0, 1120), accessParts(mainSecret, v.id).encryptionSecret)
    const { key, baseNonce } = keySchedule({ kem: 0x647a, kdf: 0x0003, aead: 0x0002, hash: 'sha512' }, shared, new Uint8Array(0))
    const fresh = aesOpen(key, baseNonce, slot.subarray(1120))
    assert.equal(fresh.length, 32)
    assert.deepEqual(sha256(fresh), locked.subarray(2 + 2 * 1168, 2 + 2 * 1168 + 32), "the fresh key's SHA-256")
    const body = locked.subarray(2 + 2 * 1168 + 32)
    assert.deepEqual(aesOpen(fresh, body.subarray(0, 12), body.subarray(12)), message)
  })
  assert.deepEqual(await open(a, locked), message)
  assert.deepEqual(await open(b, locked), message)
  await assert.rejects(open(stranger, locked), /not locked to this key/)
  for (const at of [5, 1150, 2 + 2 * 1168 + 3, locked.length - 20, locked.length - 1]) {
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
  await assert.rejects(lock([a.encryption.subarray(1)], message), /1216 bytes/)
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
  crossed.set(two.subarray(2 + SLOT_LENGTH, 2 + 2 * SLOT_LENGTH), 2 + SLOT_LENGTH)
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
