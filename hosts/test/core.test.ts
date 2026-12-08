// Entries: the framing, the text's rules, what is signed and the id, and reading one off the wire.

import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { test } from 'node:test'
import { b64u, base58, concat, hex, u32, utf8 } from '../src/bytes.ts'
import { canonical } from '../src/canonical.ts'
import { type Fields, checkFields, checkProfileSignature, entry, folderIdOf, readEntry, signEntry, splitEntries } from '../src/entry.ts'
import { sign } from '@foundationforest/keys'
import { FOLDER, HOST, PHONE, T0, asPhone, listed, listingBody, main, phone, profile, profileBody } from './fixtures.ts'

const blocks = (...parts: Uint8Array[]) => concat(...parts.flatMap((p) => [u32(p.length), p]))
const base: Fields = { v: 1, folder: FOLDER, path: 'listing/maths', time: T0, key: PHONE, body: { about: '30' } }
const code = (f: () => unknown) => {
  try {
    f()
  } catch (err) {
    return (err as { code?: string }).code
  }
  return 'ok'
}

test('an entry on the wire: three blocks, each its length in front; the id is the SHA-256 of the first two', () => {
  const e = entry(asPhone, 'listing/maths', listingBody('30'), T0)
  const text = utf8(canonical(e.fields))
  assert.deepEqual(e.bytes, blocks(text, new Uint8Array(0), e.signature))
  assert.equal(e.id, createHash('sha256').update(blocks(text, new Uint8Array(0))).digest('hex'))
  assert.equal(e.text, '{"body":{"about":"30"},"folder":"' + FOLDER + '","key":"' + PHONE + '","path":"listing/maths","time":' + T0 + ',"v":1}')
  const back = readEntry(e.bytes)
  assert.deepEqual(back.fields, e.fields)
  assert.equal(back.id, e.id)
  assert.equal(back.text, e.text)
})

test("the profile entry's folder id is the main key's public key in base58, its signature checked against it; it names no key, and nor does a delete", () => {
  const e = profile(profileBody('calculus'), T0)
  assert.equal(e.fields.folder, base58.encode(main.publicKey))
  assert.deepEqual(Object.keys(e.fields).sort(), ['body', 'folder', 'path', 'time', 'v'])
  assert.equal(checkProfileSignature(readEntry(e.bytes)), true)
  const del = profile(null, T0 + 1)
  assert.deepEqual(Object.keys(readEntry(del.bytes).fields).sort(), ['folder', 'path', 'time', 'v'])
  assert.equal(checkProfileSignature(readEntry(del.bytes)), true)
  assert.throws(() => folderIdOf(main.publicKey.subarray(1)), /32 bytes/)
})

test("the text's rules, each with its code", () => {
  const cases: Array<[string, Partial<Fields> & { [k: string]: unknown }, string]> = [
    ['v must be 1', { v: 2 as 1 }, 'version'],
    ['v 2, with a field this version does not know: the version is read first', { v: 2 as 1, extra: 1 }, 'version'],
    ['a field nobody knows', { extra: 1 }, 'shape'],
    ['a folder id that is not one', { folder: 'abc' }, 'shape'],
    ['an upper-case path', { path: 'Listing/a' }, 'path'],
    ['five segments', { path: 'a/b/c/d/e' }, 'path'],
    ['profile is a single path', { path: 'profile/x' }, 'path'],
    ['a time that is not whole', { time: 1.5 }, 'time'],
    ['a key id that is not one', { key: 'ABC' }, 'key'],
    ['the main key named: the folder id is it', { main: b64u.encode(main.publicKey) }, 'shape'],
    ['a body that is not an object', { body: [] as unknown as Fields['body'] }, 'body'],
    ['a body with a key the canonical text refuses', { body: { Bad: 1 } }, 'body'],
    ['locked and a body', { locked: 1 }, 'shape'],
    ['a delete naming files', { body: undefined, files: [{ sha256: '0'.repeat(64), type: 'image/jpeg', size: 1 }] }, 'files'],
  ]
  for (const [why, change, expected] of cases) {
    const fields = { ...base, ...change }
    for (const k of Object.keys(fields)) if (fields[k as keyof Fields] === undefined) delete fields[k as keyof Fields]
    assert.equal(code(() => checkFields(fields)), expected, why)
  }
  const { key: _, ...noKey } = base
  assert.equal(code(() => checkFields({ ...noKey, path: 'profile', body: profileBody('x') })), 'ok')
  assert.equal(code(() => checkFields({ ...noKey, path: 'profile', body: profileBody('x'), key: PHONE })), 'unlisted', 'no access key writes the profile entry')
  assert.equal(code(() => checkFields({ ...noKey, path: 'profile', body: { hosts: [HOST], start: T0 + 1 } })), 'profile', 'start after the entry')
})

test('reading off the wire: only canonical UTF-8 text, three blocks and nothing after, locked bytes only for a locked entry', () => {
  const e = entry(asPhone, 'listing/maths', listingBody('30'), T0)
  const text = utf8(e.text)
  const sig = e.signature
  const read = (bytes: Uint8Array) => code(() => readEntry(bytes))
  assert.equal(read(e.bytes), 'ok')
  assert.equal(read(concat(e.bytes, Uint8Array.of(0))), 'shape', 'bytes after the signature')
  assert.equal(read(e.bytes.subarray(0, e.bytes.length - 1)), 'shape', 'a block runs past the end')
  assert.equal(read(blocks(utf8(' ' + e.text), new Uint8Array(0), sig)), 'canonical')
  assert.equal(read(blocks(concat(Uint8Array.of(0xef, 0xbb, 0xbf), text), new Uint8Array(0), sig)), 'canonical', 'a byte order mark')
  assert.equal(read(blocks(concat(text.subarray(0, 5), Uint8Array.of(0xff), text.subarray(5)), new Uint8Array(0), sig)), 'canonical', 'not UTF-8')
  assert.equal(read(blocks(utf8(e.text.replace('"about":"30"', '"about":"30","about":"31"')), new Uint8Array(0), sig)), 'canonical', 'a key twice')
  assert.equal(read(blocks(text, Uint8Array.of(1, 2, 3), sig)), 'shape', 'locked bytes on an entry that is not locked')
  assert.equal(read(blocks(text, new Uint8Array(0), new Uint8Array(0))), 'signature', 'no signature')
  // Entries back to back split by their lengths; a length that runs past the end is refused.
  const two = concat(e.bytes, e.bytes)
  assert.deepEqual(splitEntries(two).map((b) => hex.encode(b)), [hex.encode(e.bytes), hex.encode(e.bytes)])
  assert.equal(code(() => splitEntries(concat(e.bytes, u32(9)))), 'shape')
})

test('what is signed holds its lengths, so text and locked bytes cannot trade bytes', () => {
  const fields: Fields = { v: 1, folder: FOLDER, path: 'notes/a', time: T0, key: PHONE, locked: 1 }
  const e = signEntry(fields, Uint8Array.of(1, 2, 3, 4), (bytes) => sign(phone, bytes))
  // The same bytes split another way would be another signed thing, and another id.
  const moved = concat(u32(e.text.length + 1), utf8(e.text), Uint8Array.of(1), u32(3), Uint8Array.of(2, 3, 4))
  assert.notDeepEqual(moved, e.signed)
  assert.equal(e.signed.length, 4 + e.text.length + 4 + 4)
})

test('listed and profile body helpers build what checkProfileBody takes', () => {
  assert.equal(code(() => checkFields({ v: 1, folder: FOLDER, path: 'profile', time: T0, body: profileBody('x', { keys: [listed(['write'])] }) })), 'ok')
})
