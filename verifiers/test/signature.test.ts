// The verifier's signature: what it signs, its JSON in one spelling, the facts list beside it, the
// pinned vectors, and the main way to keep it, a locked entry in the person's Profiles folder.

import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { base58 } from '@scure/base'
import { poseidon3 } from 'poseidon-lite/poseidon3'
import { accessKey, folderKey, mainKey, textHash, verifierNumber } from '@foundationforest/keys'
import { canonical, checkPath, entry, folderIdOf, listKey, lockedEntry, openEntry, profileEntry, viewFolder, type Body } from '@foundationforest/hosts'
import { checkNumber, packSignature, signNumber } from '../src/key.ts'
import { hashNumber, readFields } from '../src/signature.ts'
import { FACTS_LISTED, checkSignature, factsNumber, madeForOf, newFact, readSignature, signPerson, signaturePath, verifierKey } from '../src/index.ts'
import { KEYS, LIST, NAME, OTHER_NAME, SEED, SIGNATURE, T0, base64url, otherVerifier, signFor, stranger, verifier } from './fixtures.ts'

const VECTORS = JSON.parse(readFileSync(new URL('./vectors.json', import.meta.url), 'utf8'))
const B64URL = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'
const toNumber = (bytes: Uint8Array) => bytes.reduce((v, b) => (v << 8n) | BigInt(b), 0n)

test('the pinned vectors: the key, the facts number, the signature and two made-for numbers', async () => {
  const key = verifierKey(Uint8Array.from(Buffer.from(VECTORS.verifierSecret, 'hex')))
  assert.equal(key.key, VECTORS.key)
  assert.equal(factsNumber(VECTORS.factList).toString(), VECTORS.factsNumber)
  const number = await verifierNumber(SEED, VECTORS.name)
  assert.equal(String(number), VECTORS.signature.number)
  assert.deepEqual(signPerson(key, { name: VECTORS.name, number, facts: BigInt(VECTORS.factsNumber), factList: VECTORS.factList }), VECTORS.signature)
  assert.equal(checkSignature(VECTORS.signature), true)
  const [forFolder, forReader] = VECTORS.madeFor
  assert.equal(madeForOf(forFolder.folder).toString(), forFolder.number)
  assert.equal(madeForOf(forReader.folder, { time: forReader.time, to: forReader.to }).toString(), forReader.number)
  // Each recomputed by hand: a fact's leaf, the tree, what is signed, and made for.
  const leaf = (f: { name: string; value: string; salt: string }) => poseidon3([toNumber(textHash(f.name)), toNumber(textHash(f.value)), BigInt(f.salt)])
  const { poseidon2 } = await import('poseidon-lite/poseidon2')
  let level = [...VECTORS.factList.map(leaf), ...Array(FACTS_LISTED - VECTORS.factList.length).fill(0n)]
  while (level.length > 1) level = Array.from({ length: level.length / 2 }, (_, i) => poseidon2([level[2 * i], level[2 * i + 1]]))
  assert.equal(level[0].toString(), VECTORS.factsNumber)
  const signed = poseidon3([toNumber(textHash(`forest/verifier/${VECTORS.name}`)), number, BigInt(VECTORS.factsNumber)])
  assert.equal(checkNumber(key.point, signed, readFields(VECTORS.signature, true).signed), true)
  // The folder is keys/'s test person's tutoring/tutor main public key, in base58.
  const main = KEYS.profiles.find((p: { label: string }) => p.label === 'tutoring/tutor').mainPublicKey
  assert.equal(forFolder.folder, base58.encode(Uint8Array.from(Buffer.from(main, 'hex'))))
  assert.equal(forFolder.number, String(toNumber(textHash(`{"folder":"${forFolder.folder}"}`))))
  assert.equal(forReader.number, String(toNumber(textHash(`{"folder":"${forReader.folder}","time":${forReader.time},"to":${JSON.stringify(forReader.to)}}`))))
})

test('the verifier signs Poseidon(name hash, number, facts), name hash first, and nothing it is handed raw', () => {
  const read = readFields(SIGNATURE, true)
  assert.equal(checkNumber(verifier.point, poseidon3([hashNumber(`forest/verifier/${NAME}`), read.number, read.facts]), read.signed), true)
  assert.equal(checkNumber(verifier.point, poseidon3([read.number, hashNumber(`forest/verifier/${NAME}`), read.facts]), read.signed), false)
  // A signature on the bare number it was handed is not one.
  const bare = signNumber(verifier, read.number)
  assert.equal(checkSignature({ ...SIGNATURE, signature: base64url(packSignature(bare)) }), false)
})

test("it checks only as signed: another name, number, facts or key fails, and so does a stranger's", async () => {
  assert.equal(checkSignature(SIGNATURE), true)
  assert.equal(checkSignature({ ...SIGNATURE, name: OTHER_NAME }), false)
  assert.equal(checkSignature({ ...SIGNATURE, number: String(BigInt(SIGNATURE.number) + 1n) }), false)
  const { factList: _, ...listless } = SIGNATURE
  assert.equal(checkSignature({ ...listless, facts: '7' }), false)
  assert.equal(checkSignature({ ...SIGNATURE, key: otherVerifier.key }), false)
  assert.equal(checkSignature({ ...(await signFor(SEED, stranger)), key: verifier.key }), false)
})

test('its JSON: the standard\'s fields in one spelling, a facts list that makes its facts, and other fields passing through', () => {
  assert.deepEqual(Object.keys(SIGNATURE).sort(), ['factList', 'facts', 'key', 'name', 'number', 'signature'])
  const added = signPerson(verifier, { name: NAME, number: 5n, facts: 6n, document: 'passport', level: 2 })
  assert.equal(added.document, 'passport')
  assert.equal(added.level, 2)
  assert.deepEqual(readSignature(added), added)
  assert.equal(checkSignature(added), true)
  // As it is, it is a canonical entry body.
  assert.doesNotThrow(() => canonical(SIGNATURE))
  const { factList: _, ...listless } = SIGNATURE
  const sig = SIGNATURE.signature
  for (const [what, value] of [
    ['not an object', [SIGNATURE]],
    ['no key', { ...SIGNATURE, key: undefined }],
    ['a key in upper case', { ...SIGNATURE, key: SIGNATURE.key.toUpperCase() }],
    ['a name that is not text', { ...SIGNATURE, name: 7 }],
    ['a name with a lone surrogate', { ...SIGNATURE, name: '\ud800' }],
    ['a number with a leading zero', { ...SIGNATURE, number: '0' + SIGNATURE.number }],
    ['a number as a number', { ...SIGNATURE, number: 5 }],
    ['a number not below the order', { ...listless, number: '21888242871839275222246405745257275088548364400416034343698204186575808495617' }],
    ['facts in hex', { ...listless, facts: '0x10' }],
    ['a signature with padding', { ...SIGNATURE, signature: sig + '==' }],
    ['a signature in base64', { ...SIGNATURE, signature: sig.replace(/-/g, '+').replace(/_/g, '/') }],
    ['a signature a byte short', { ...SIGNATURE, signature: sig.slice(0, -2) }],
    ['a signature with an unused bit set', { ...SIGNATURE, signature: sig.slice(0, -1) + B64URL[B64URL.indexOf(sig.at(-1)!) | 1] }],
    ['a signature with S plus l', { ...SIGNATURE, signature: raiseS(sig) }],
    ['a facts list that does not make the facts', { ...SIGNATURE, factList: LIST.slice(1) }],
    ['a facts list that is not a list', { ...SIGNATURE, factList: { 0: LIST[0] } }],
    ['a fact with a field more', { ...SIGNATURE, factList: [{ ...LIST[0], note: 'x' }, ...LIST.slice(1)] }],
    ['a fact with its salt as a number', { ...SIGNATURE, factList: [{ ...LIST[0], salt: 1111 }, ...LIST.slice(1)] }],
    ['a fact with a salt with a leading zero', { ...SIGNATURE, factList: [{ ...LIST[0], salt: '01111' }, ...LIST.slice(1)] }],
  ] as const) {
    assert.throws(() => readSignature(value), what)
    assert.equal(checkSignature(value), false, what)
  }
  assert.throws(() => factsNumber(Array(FACTS_LISTED + 1).fill(LIST[0])), /up to 256/)
  assert.match(newFact('nationality', 'ES').salt, /^[1-9][0-9]*$/)
  assert.throws(() => newFact('\ud800', 'x'), /text/)
})

test('the main way to keep it: a locked entry at signature/<16 random bytes> in the Profiles folder, whose path names no verifier', async () => {
  const paths = [signaturePath(), signaturePath()]
  for (const path of paths) {
    assert.match(path, /^signature\/[0-9a-f]{32}$/)
    assert.doesNotThrow(() => checkPath(path))
    assert.ok(!path.includes(verifier.key.slice(0, 8)))
  }
  assert.notEqual(paths[0], paths[1], 'two devices never write to the same path')
  // The person's Profiles folder: the empty label's main key, an access key that writes, and its first folder key.
  const main = await mainKey(SEED, '')
  const folder = folderIdOf(main.publicKey)
  const id = '000102030405060708090a0b0c0d0e0f'
  const key = await accessKey(main.secret, id)
  const profile = profileEntry(main, { hosts: ['https://host-a.example'], folderKey: 1, keys: [listKey(key, id, ['read', 'write']) as unknown as Body] }, T0)
  const folderKeys = new Map([[1, await folderKey(main.secret, 1)]])
  const kept = await lockedEntry({ folder, id, key }, paths[0]!, SIGNATURE as unknown as Body, T0, { count: 1, key: folderKeys.get(1)! })
  const view = viewFolder(folder, [profile, kept, entry({ folder, id, key }, 'notes/x', { text: 'beside it' }, T0)], T0)
  const opened = await openEntry(view.current.get(paths[0]!)!, folderKeys)
  assert.deepEqual(readSignature(opened.body), SIGNATURE)
  assert.equal(checkSignature(opened.body), true)
  // Outside the lock, nothing says which verifier signed.
  assert.ok(!new TextDecoder().decode(kept.bytes).includes(verifier.key))
  assert.ok(!new TextDecoder().decode(kept.bytes).includes(NAME))
})

function raiseS(signature: string): string {
  const bytes = Uint8Array.from(Buffer.from(signature.replace(/-/g, '+').replace(/_/g, '/'), 'base64'))
  let s = 0n
  for (let i = 31; i >= 0; i--) s = (s << 8n) | BigInt(bytes[32 + i]!)
  s += 2736030358979909402780800718157159386076813972158567259200215660948447373041n
  for (let i = 0; i < 32; i++) bytes[32 + i] = Number((s >> BigInt(8 * i)) & 0xffn)
  return base64url(bytes)
}

