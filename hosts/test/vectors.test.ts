// The pinned vectors, made again by the library and checked by a second implementation: Node's own
// SHA-256, HKDF and AES-GCM, @noble/post-quantum's SLH-DSA, ML-DSA and ML-KEM called directly,
// Node's ECDSA, HPKE worked out by hand (keys/test/hpke.ts), and canonical JSON written here.

import assert from 'node:assert/strict'
import { createDecipheriv, createHash, createPublicKey, hkdfSync, verify as nodeVerify } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { ml_kem1024_p384 } from '@noble/post-quantum/hybrid.js'
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js'
import { slh_dsa_sha2_256f } from '@noble/post-quantum/slh-dsa.js'
import { base58, base64urlnopad as b64u, hex } from '@scure/base'
import { aesOpen, keySchedule } from '../../keys/test/hpke.ts'
import { readEntry } from '../src/entry.ts'
import { openEntry } from '../src/locked.ts'
import { openNote } from '../src/notes.ts'
import { KEYS, LAPTOP, PHONE, phone } from './fixtures.ts'
import { LETTERS, vectorEntries, vectors } from './vectors.ts'

const V = JSON.parse(readFileSync(new URL('./vectors.json', import.meta.url), 'utf8'))
const made = await vectors()
const entries = await vectorEntries()
const tutor = KEYS.profiles.find((p: { label: string }) => p.label === 'tutoring/tutor')
const mainSecret = hex.decode(tutor.mainSecret)

const utf8 = (text: string) => new TextEncoder().encode(text)
const sha256 = (bytes: Uint8Array) => new Uint8Array(createHash('sha256').update(bytes).digest())
const sha512 = (bytes: Uint8Array) => new Uint8Array(createHash('sha512').update(bytes).digest())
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

// A full signature, checked in two halves: ML-DSA-87 by noble directly, ECDSA P-384 by Node.
function fullSignatureChecks(signing: Uint8Array, bytes: Uint8Array, signature: Uint8Array): boolean {
  const m = join(utf8('CompositeAlgorithmSignatures2025'), utf8('COMPSIG-MLDSA87-ECDSA-P384-SHA512'), Uint8Array.of(0), sha512(bytes))
  const first = ml_dsa87.verify(signature.subarray(0, 4627), m, signing.subarray(0, 2592), { context: utf8('COMPSIG-MLDSA87-ECDSA-P384-SHA512') })
  const key = createPublicKey({ key: Buffer.concat([hex.decode('3076301006072a8648ce3d020106052b81040022036200'), signing.subarray(2592)]), format: 'der', type: 'spki' })
  return first && nodeVerify('sha384', m, { key, dsaEncoding: 'der' }, signature.subarray(4627))
}

test('the library makes every vector again, byte for byte', () => {
  assert.deepEqual(made, V)
})

test('the profile entry: canonical text, signed with its lengths by the main key it names, whose fingerprint is the folder id', async () => {
  const text = V.profileEntry.text
  const fields = JSON.parse(text)
  assert.equal(canonicalJson(fields), text)
  const mainPublic = hex.decode(tutor.mainPublicKey)
  assert.equal(fields.main, b64u.encode(mainPublic))
  assert.equal(base58.encode(sha256(mainPublic)), V.folder)
  assert.equal(fields.folder, V.folder)
  const { signature } = entries.profile
  assert.equal(hex.encode(sha256(signature)), V.profileEntry.signatureSha256)
  const f = frame(text, new Uint8Array(0), signature)
  assert.equal(f.id, V.profileEntry.id)
  assert.equal(hex.encode(sha256(f.bytes)), V.profileEntry.bytesSha256)
  assert.equal(slh_dsa_sha2_256f.verify(signature, f.signed, mainPublic), true)
  // Its listed keys are keys/'s; its knock key is knock key 1.
  const [p, l] = fields.body.keys
  const [phoneV, laptopV] = KEYS.accessKeys
  assert.equal(p.id, PHONE)
  assert.equal(hex.encode(sha256(b64u.decode(p.signing))), phoneV.signingSha256)
  assert.equal(hex.encode(b64u.decode(p.small)), phoneV.small)
  assert.equal(hex.encode(sha256(b64u.decode(p.encryption))), phoneV.encryptionSha256)
  assert.equal(l.id, LAPTOP)
  assert.equal(hex.encode(sha256(b64u.decode(l.signing))), laptopV.signingSha256)
  assert.equal(l.encryption, undefined)
  assert.equal(hex.encode(sha256(b64u.decode(fields.body.knock.key))), KEYS.knockKeys[0].encryptionSha256)
})

test("the phone's note: HPKE to its encryption key alone, opened by hand, holds folder key 1", async () => {
  const note = b64u.decode(V.profileEntry.note)
  assert.deepEqual([...note.subarray(0, 2)], [0, 1], 'locked to one key')
  const slot = note.subarray(2, 2 + 1713)
  const encryptionSeed = derive(derive(mainSecret, `access/${PHONE}`, 32), 'encrypt', 32)
  const shared = ml_kem1024_p384.decapsulate(slot.subarray(0, 1665), encryptionSeed)
  const { key, baseNonce } = keySchedule({ kem: 0x0051, kdf: 0x0003, aead: 0x0002, hash: 'sha512' }, shared, new Uint8Array(0))
  const fresh = aesOpen(key, baseNonce, slot.subarray(1665))
  assert.deepEqual(note.subarray(2 + 1713, 2 + 1713 + 32), sha256(fresh))
  const body = note.subarray(2 + 1713 + 32)
  const holds = new TextDecoder().decode(aesOpen(fresh, body.subarray(0, 12), body.subarray(12)))
  assert.equal(holds, V.profileEntry.noteHolds)
  assert.equal(JSON.parse(holds).folderKeys[0].key, b64u.encode(hex.decode(KEYS.folderKeys[0].key)))
  const opened = await openNote(phone, V.profileEntry.note)
  assert.equal(hex.encode(opened.folderKeys.get(1)!), KEYS.folderKeys[0].key)
})

test('an access key entry and a delete: each signed with a full signature by the key it names; the listing names its file by hash', () => {
  const [phoneV] = KEYS.accessKeys
  for (const [v, e] of [[V.listing, entries.listing], [V.deleted, entries.deleted]] as const) {
    const fields = JSON.parse(v.text)
    assert.equal(canonicalJson(fields), v.text)
    assert.equal(fields.key, PHONE)
    assert.equal(hex.encode(sha256(e.signature)), v.signatureSha256)
    const f = frame(v.text, new Uint8Array(0), e.signature)
    assert.equal(f.id, v.id)
    assert.equal(hex.encode(sha256(f.bytes)), v.bytesSha256)
    assert.equal(hex.encode(sha256(phone.signing)), phoneV.signingSha256)
    assert.equal(fullSignatureChecks(phone.signing, f.signed, e.signature), true)
    assert.equal(fullSignatureChecks(phone.signing, f.signed, entries.profile.signature.subarray(0, e.signature.length)), false)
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
  assert.equal(fullSignatureChecks(phone.signing, f.signed, entries.locked.signature), true)
  assert.deepEqual((await openEntry(readEntry(f.bytes), new Map([[1, folder1]]))).body, JSON.parse(V.lockedEntry.holds).body)
})

test('the framing: four bytes of length, big-endian, before the text and before the locked bytes', () => {
  const text = V.deleted.text
  assert.equal(V.framing.textLength, hex.encode(length(utf8(text).length)))
  assert.equal(V.framing.signedHex, hex.encode(join(length(utf8(text).length), utf8(text), length(0))))
  assert.equal(hex.encode(sha256(hex.decode(V.framing.signedHex))), V.deleted.id)
})
