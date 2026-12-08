// The pinned vectors, made again by the library and checked by a second implementation: Node's own
// SHA-256, HKDF, AES-GCM and Ed25519, @noble/post-quantum's SLH-DSA and X-Wing called directly, HPKE
// worked out by hand (keys/test/hpke.ts), and canonical JSON written here.

import assert from 'node:assert/strict'
import { createDecipheriv, createHash, createPublicKey, hkdfSync, verify as nodeVerify } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { ml_kem768_x25519 } from '@noble/post-quantum/hybrid.js'
import { slh_dsa_sha2_128f } from '@noble/post-quantum/slh-dsa.js'
import { base58, base64urlnopad as b64u, hex } from '@scure/base'
import { knockKey } from '@foundationforest/keys'
import { aesOpen, keySchedule } from '../../keys/test/hpke.ts'
import { openItem, readItem } from '../src/conversations.ts'
import { readEntry } from '../src/entry.ts'
import { readKnock, unlockKnock } from '../src/knocks.ts'
import { openEntry } from '../src/locked.ts'
import { openNote } from '../src/notes.ts'
import { FOLDER, KEYS, LAPTOP, PHONE, phone } from './fixtures.ts'
import { CONVERSATION_HOST, LETTERS, vectorEntries, vectors } from './vectors.ts'

const V = JSON.parse(readFileSync(new URL('./vectors.json', import.meta.url), 'utf8'))
const made = await vectors()
const entries = await vectorEntries()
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

/** What is signed, the id, and the entry on the wire, from the text, the locked bytes and the signature. */
function frame(text: string, locked: Uint8Array, signature: Uint8Array) {
  const signed = join(length(utf8(text).length), utf8(text), length(locked.length), locked)
  return { signed, id: hex.encode(sha256(signed)), bytes: join(signed, length(signature.length), signature) }
}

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

test('the profile entry: canonical text, signed with its lengths by the main key, whose public key is the folder id', async () => {
  const text = V.profileEntry.text
  const fields = JSON.parse(text)
  assert.equal(canonicalJson(fields), text)
  const mainPublic = hex.decode(tutor.mainPublicKey)
  assert.equal(base58.encode(mainPublic), V.folder)
  assert.deepEqual(Object.keys(fields).sort(), ['body', 'folder', 'path', 'time', 'v'])
  assert.equal(fields.folder, V.folder)
  const { signature } = entries.profile
  assert.equal(hex.encode(sha256(signature)), V.profileEntry.signatureSha256)
  const f = frame(text, new Uint8Array(0), signature)
  assert.equal(f.id, V.profileEntry.id)
  assert.equal(hex.encode(sha256(f.bytes)), V.profileEntry.bytesSha256)
  assert.equal(slh_dsa_sha2_128f.verify(signature, f.signed, mainPublic), true)
  // Its listed keys are keys/'s; its knock key is knock key 1.
  const [p, l] = fields.body.keys
  const [phoneV, laptopV] = KEYS.accessKeys
  assert.equal(p.id, PHONE)
  assert.equal(hex.encode(b64u.decode(p.signing)), phoneV.signing)
  assert.equal(hex.encode(sha256(b64u.decode(p.encryption))), phoneV.encryptionSha256)
  assert.equal(l.id, LAPTOP)
  assert.equal(hex.encode(b64u.decode(l.signing)), laptopV.signing)
  assert.equal(l.encryption, undefined)
  assert.equal(hex.encode(sha256(b64u.decode(fields.body.knock.key))), KEYS.knockKeys[0].encryptionSha256)
})

test("the phone's note: HPKE to its encryption key alone, opened by hand, holds folder key 1", async () => {
  const note = b64u.decode(V.profileEntry.note)
  const encryptionSeed = derive(derive(mainSecret, `access/${PHONE}`, 32), 'encrypt', 32)
  const holds = new TextDecoder().decode(openOne(note, encryptionSeed))
  assert.equal(holds, V.profileEntry.noteHolds)
  assert.equal(JSON.parse(holds).folderKeys[0].key, b64u.encode(hex.decode(KEYS.folderKeys[0].key)))
  const opened = await openNote(phone, V.profileEntry.note)
  assert.equal(hex.encode(opened.folderKeys.get(1)!), KEYS.folderKeys[0].key)
})

test('an access key entry and a delete: each signed by the key it names; the listing names its file by hash', () => {
  const [phoneV] = KEYS.accessKeys
  for (const [v, e] of [[V.listing, entries.listing], [V.deleted, entries.deleted]] as const) {
    const fields = JSON.parse(v.text)
    assert.equal(canonicalJson(fields), v.text)
    assert.equal(fields.key, PHONE)
    assert.equal(hex.encode(sha256(e.signature)), v.signatureSha256)
    const f = frame(v.text, new Uint8Array(0), e.signature)
    assert.equal(f.id, v.id)
    assert.equal(hex.encode(sha256(f.bytes)), v.bytesSha256)
    assert.equal(hex.encode(phone.signing), phoneV.signing)
    assert.equal(signatureChecks(phone.signing, f.signed, e.signature), true)
    assert.equal(signatureChecks(phone.signing, f.signed, entries.profile.signature.subarray(0, e.signature.length)), false)
  }
  assert.equal(JSON.parse(V.deleted.text).body, undefined, 'no body: a delete')
  const [file] = JSON.parse(V.listing.text).files
  assert.equal(V.listing.file.text, new TextDecoder().decode(LETTERS))
  assert.deepEqual(file, { sha256: hex.encode(sha256(LETTERS)), type: 'text/plain', size: 26 })
})

test('a locked entry: its locked bytes open by hand with folder key 1; the signature covers them', async () => {
  const locked = hex.decode(V.lockedEntry.lockedHex)
  const folder1 = hex.decode(KEYS.folderKeys[0].key)
  const d = createDecipheriv('aes-256-gcm', folder1, locked.subarray(0, 12))
  d.setAuthTag(locked.subarray(locked.length - 16))
  assert.equal(Buffer.concat([d.update(locked.subarray(12, locked.length - 16)), d.final()]).toString('utf8'), V.lockedEntry.holds)
  const fields = JSON.parse(V.lockedEntry.text)
  assert.equal(fields.locked, 1)
  assert.equal(canonicalJson(fields), V.lockedEntry.text)
  const f = frame(V.lockedEntry.text, locked, entries.locked.signature)
  assert.equal(f.id, V.lockedEntry.id)
  assert.equal(hex.encode(sha256(f.bytes)), V.lockedEntry.bytesSha256)
  assert.equal(signatureChecks(phone.signing, f.signed, entries.locked.signature), true)
  assert.deepEqual((await openEntry(readEntry(f.bytes), new Map([[1, folder1]]))).body, JSON.parse(V.lockedEntry.holds).body)
})

test('the framing: four bytes of length, big-endian, before the text and before the locked bytes', () => {
  const text = V.deleted.text
  assert.equal(V.framing.textLength, hex.encode(length(utf8(text).length)))
  assert.equal(V.framing.signedHex, hex.encode(join(length(utf8(text).length), utf8(text), length(0))))
  assert.equal(hex.encode(sha256(hex.decode(V.framing.signedHex))), V.deleted.id)
})

test("a conversation's address and knock id: HKDF-SHA512 of its key, with an empty salt, with `address` and with `knock/<folder id>`, 32 bytes, in base58", () => {
  const key = hex.decode(V.conversation.keyHex)
  assert.equal(base58.encode(derive(key, 'address', 32)), V.conversation.address)
  assert.equal(base58.encode(derive(key, `knock/${FOLDER}`, 32)), V.conversation.knockId)
})

test("an item: its outside text names the address; its locked bytes open by hand with the conversation key to signed text, framed as an entry with no locked bytes, with the phone's signature", async () => {
  const v = V.conversation.message
  const key = hex.decode(V.conversation.keyHex)
  assert.deepEqual(JSON.parse(v.text), { address: V.conversation.address, v: 1 })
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
  assert.deepEqual([inside.address, inside.folder, inside.key], [V.conversation.address, V.folder, PHONE])
  // Ed25519 over what an entry with this text and no locked bytes signs.
  assert.equal(signature.length, 64)
  assert.equal(signatureChecks(phone.signing, join(length(text.length), text, length(0)), signature), true)
  const opened = await openItem(readItem(bytes), key)
  assert.equal(opened.kind, 'message')
  assert.equal(opened.signed.text, v.inside)
})

test('a knock: its outside text names the folder, the knock id and the count; its locked bytes open by hand with knock key 1 to canonical text, no signature: the host and the conversation key, which gives the knock id', async () => {
  const v = V.conversation.knock
  const outside = JSON.parse(v.text)
  assert.deepEqual(outside, { count: 1, knock: V.conversation.knockId, to: V.folder, v: 1 })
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
  assert.deepEqual(inside, { conversationKey: b64u.encode(hex.decode(V.conversation.keyHex)), host: CONVERSATION_HOST, v: 1 })
  // The key inside gives the knock id outside, for the folder outside: nothing else ties the two.
  assert.equal(base58.encode(derive(b64u.decode(inside.conversationKey), `knock/${outside.to}`, 32)), outside.knock)
  assert.equal(hex.encode((await knockKey(mainSecret, 1)).secret), KEYS.knockKeys[0].secret)
  const unlocked = await unlockKnock(readKnock(bytes), new Map([[1, secret]]))
  assert.equal(unlocked.address, V.conversation.address)
})
