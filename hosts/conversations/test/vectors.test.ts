// The pinned conversation vectors, made again by the library and checked by a second implementation:
// Node's own SHA-256, HKDF, AES-GCM and Ed25519, @noble/post-quantum's X-Wing called directly, HPKE
// worked out by hand (keys/test/hpke.ts), and canonical JSON written here.

import assert from 'node:assert/strict'
import { createDecipheriv, createHash, createPublicKey, hkdfSync, verify as nodeVerify } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { ml_kem768_x25519 } from '@noble/post-quantum/hybrid.js'
import { base58, base64urlnopad as b64u, hex } from '@scure/base'
import { knockKey } from '@foundationforest/keys'
import { aesOpen, keySchedule } from '../../../keys/test/hpke.ts'
import { openItem, readItem, readKnock, readKnocksRequest, unlockKnock } from './lib.ts'
import { FOLDER, KEYS, PHONE, phone } from './fixtures.ts'
import { CONVERSATION_HOST, vectors } from './vectors.ts'

const V = JSON.parse(readFileSync(new URL('./vectors.json', import.meta.url), 'utf8'))
const made = await vectors()
const tutor = KEYS.profiles.find((p: { label: string }) => p.label === 'tutoring/tutor')
const mainSecret = hex.decode(tutor.mainSecret)

const utf8 = (text: string) => new TextEncoder().encode(text)
const sha256 = (bytes: Uint8Array) => new Uint8Array(createHash('sha256').update(bytes).digest())
const join = (...parts: Uint8Array[]) => Uint8Array.from(parts.flatMap((p) => [...p]))
const length = (n: number) => Uint8Array.of(n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255)
const derive = (secret: Uint8Array, text: string, n: number) => new Uint8Array(hkdfSync('sha512', secret, new Uint8Array(0), utf8(text), n))

// Canonical JSON for the narrowed values the standard uses: keys sorted by code unit, no space.
const canonicalJson = (v: unknown): string =>
  Array.isArray(v) ? `[${v.map(canonicalJson).join(',')}]` : v !== null && typeof v === 'object' ? `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${canonicalJson((v as Record<string, unknown>)[k])}`).join(',')}}` : JSON.stringify(v)

/** Blocks, each its four bytes of length and its bytes, read by hand: exactly `count`, nothing after. */
function split(bytes: Uint8Array, count: number): Uint8Array[] {
  const out: Uint8Array[] = []
  let at = 0
  for (let i = 0; i < count; i++) {
    const n = (bytes[at]! << 24) | (bytes[at + 1]! << 16) | (bytes[at + 2]! << 8) | bytes[at + 3]!
    out.push(bytes.subarray(at + 4, at + 4 + n))
    at += 4 + n
  }
  assert.equal(at, bytes.length, 'nothing after the last block')
  return out
}

/** AES-256-GCM opened by Node: a 12-byte nonce, then the locked bytes and their 16-byte tag. */
function aesGcmOpen(key: Uint8Array, locked: Uint8Array): Uint8Array {
  const d = createDecipheriv('aes-256-gcm', key, locked.subarray(0, 12))
  d.setAuthTag(locked.subarray(locked.length - 16))
  return new Uint8Array(Buffer.concat([d.update(locked.subarray(12, locked.length - 16)), d.final()]))
}

// An access key's signature, checked by Node's Ed25519: the 32-byte public key as SPKI.
function signatureChecks(signing: Uint8Array, bytes: Uint8Array, signature: Uint8Array): boolean {
  const key = createPublicKey({ key: Buffer.concat([hex.decode('302a300506032b6570032100'), signing]), format: 'der', type: 'spki' })
  return nodeVerify(null, bytes, key, signature)
}

// keys' lock to one key: the count, one slot (X-Wing in HPKE: 1,120 bytes encapsulated, then the
// fresh key locked, 32 bytes and a 16-byte tag), the fresh key's SHA-256, then AES-GCM.
const SLOT = 1120 + 32 + 16
function openOne(locked: Uint8Array, seed: Uint8Array): Uint8Array {
  assert.deepEqual([...locked.subarray(0, 2)], [0, 1], 'locked to one key')
  const slot = locked.subarray(2, 2 + SLOT)
  const shared = ml_kem768_x25519.decapsulate(slot.subarray(0, 1120), seed)
  const { key, baseNonce } = keySchedule({ kem: 0x647a, kdf: 0x0003, aead: 0x0002, hash: 'sha512' }, shared, new Uint8Array(0))
  const fresh = aesOpen(key, baseNonce, slot.subarray(1120))
  assert.deepEqual(locked.subarray(2 + SLOT, 2 + SLOT + 32), sha256(fresh))
  return aesGcmOpen(fresh, locked.subarray(2 + SLOT + 32))
}

test('the library makes every vector again, byte for byte', () => {
  assert.deepEqual(made, V)
})

test("a conversation's address and knock id: HKDF-SHA512 of its key, with an empty salt, with `address` and with `knock/<folder id>`, 32 bytes, in base58", () => {
  const key = hex.decode(V.keyHex)
  assert.equal(base58.encode(derive(key, 'address', 32)), V.address)
  assert.equal(base58.encode(derive(key, `knock/${FOLDER}`, 32)), V.knockId)
})

test("an item: its outside text names the address; its locked bytes open by hand with the conversation key to signed text, framed as an entry with no locked bytes, with the phone's signature", async () => {
  const v = V.message
  const key = hex.decode(V.keyHex)
  assert.deepEqual(JSON.parse(v.text), { address: V.address, v: 1 })
  assert.equal(canonicalJson(JSON.parse(v.text)), v.text)
  const locked = hex.decode(v.lockedHex)
  const bytes = join(length(utf8(v.text).length), utf8(v.text), length(locked.length), locked)
  assert.equal(hex.encode(sha256(bytes)), v.bytesSha256)
  const [text, empty, signature] = split(aesGcmOpen(key, locked), 3) as [Uint8Array, Uint8Array, Uint8Array]
  assert.equal(new TextDecoder().decode(text), v.inside)
  assert.equal(empty.length, 0)
  assert.equal(hex.encode(signature), v.signatureHex)
  const inside = JSON.parse(v.inside)
  assert.equal(canonicalJson(inside), v.inside)
  assert.deepEqual([inside.address, inside.folder, inside.key], [V.address, V.folder, PHONE])
  // Ed25519 over what an entry with this text and no locked bytes signs.
  assert.equal(signature.length, 64)
  assert.equal(signatureChecks(phone.signing, join(length(text.length), text, length(0)), signature), true)
  const opened = await openItem(readItem(bytes), key)
  assert.equal(opened.kind, 'message')
  assert.equal(opened.signed.text, v.inside)
})

test('a knock: its outside text names the folder, the knock id and the count; its locked bytes open by hand with knock key 1 to canonical text, no signature: the host and the conversation key, which gives the knock id', async () => {
  const v = V.knock
  const outside = JSON.parse(v.text)
  assert.deepEqual(outside, { count: 1, knock: V.knockId, to: V.folder, v: 1 })
  assert.equal(canonicalJson(outside), v.text)
  const locked = hex.decode(v.lockedHex)
  const bytes = join(length(utf8(v.text).length), utf8(v.text), length(locked.length), locked)
  assert.equal(hex.encode(sha256(bytes)), v.bytesSha256)
  // keys' lock to knock key 1, opened by hand with its secret.
  const secret = hex.decode(KEYS.knockKeys[0].secret)
  const text = new TextDecoder().decode(openOne(locked, secret))
  assert.equal(text, v.inside)
  const inside = JSON.parse(text)
  assert.equal(canonicalJson(inside), text)
  assert.deepEqual(inside, { conversationKey: b64u.encode(hex.decode(V.keyHex)), host: CONVERSATION_HOST, v: 1 })
  // The key inside gives the knock id outside, for the folder outside: nothing else ties the two.
  assert.equal(base58.encode(derive(b64u.decode(inside.conversationKey), `knock/${outside.to}`, 32)), outside.knock)
  assert.equal(hex.encode((await knockKey(mainSecret, 1)).secret), KEYS.knockKeys[0].secret)
  const unlocked = await unlockKnock(readKnock(bytes), new Map([[1, secret]]))
  assert.equal(unlocked.address, V.address)
})

test('a list request: signed text, framed as an entry with no locked bytes, signed by the phone; its cursor is signed with it', () => {
  const v = V.listRequest
  const fields = JSON.parse(v.text)
  assert.equal(canonicalJson(fields), v.text)
  assert.deepEqual(fields, { after: 0, folder: V.folder, key: PHONE, request: 'list', time: fields.time, v: 1 })
  const [text, empty, signature] = split(hex.decode(v.bytesHex), 3) as [Uint8Array, Uint8Array, Uint8Array]
  assert.equal(new TextDecoder().decode(text), v.text)
  assert.equal(empty.length, 0)
  assert.equal(hex.encode(signature), v.signatureHex)
  assert.equal(signatureChecks(phone.signing, join(length(text.length), text, length(0)), signature), true)
  assert.equal(readKnocksRequest(hex.decode(v.bytesHex)).value.after, 0)
})
