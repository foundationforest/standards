// Trying hard to break each promise. Every test names the promise and says what was tried; a test
// that shows an attack succeeding says so in its name (FINDING), and README.md lists it as a limit.
// Other attack tests live next to the code they attack: host.test.ts, view.test.ts, locked.test.ts.

import assert from 'node:assert/strict'
import { after, before, describe, test } from 'node:test'
import { ed25519 } from '@noble/curves/ed25519.js'
import { sha512 } from '@noble/hashes/sha2.js'
import { accessKey, check, folderKey, mainKey } from '@foundationforest/keys'
import { b64u, concat, hex } from '../src/bytes.ts'
import { readFolder, write } from '../src/client.ts'
import { type Entry, type Fields, checkProfileSignature, entry, folderIdOf, profileEntry, readEntry, signEntry } from '../src/entry.ts'
import { endKey, giveNotes } from '../src/notes.ts'
import { viewFolder } from '../src/view.ts'
import { FOLDER, HOST, LAPTOP, MINUTE, OTHER_FOLDER, PHONE, SEED, T0, asPhone, laptop, listed, listingBody, main, other, phone, profile, profileBody } from './fixtures.ts'
import { give, startHost, taken } from './helpers.ts'
import { TestHost } from '../src/test-host.ts'

const code = (f: () => unknown) => {
  try {
    f()
  } catch (err) {
    return (err as { code?: string }).code
  }
  return 'ok'
}
const p0 = profile(profileBody('calculus', { keys: [listed(['read', 'write'])], extra: { folderKey: 1 } }), T0)
const listing = entry(asPhone, 'listing/maths', listingBody('30'), T0)

// Ed25519's group order, and another signature by a key for the same bytes: RFC 8032's signing with
// a random nonce in place of the hashed one. Anyone with the key can make it, and it checks.
const L = 2n ** 252n + 27742317777372353535851937790883648493n
const littleEndian = (bytes: Uint8Array) => bytes.reduceRight((n, b) => (n << 8n) | BigInt(b), 0n)
function signAgain(secret: Uint8Array, message: Uint8Array): Uint8Array {
  const { scalar, pointBytes } = ed25519.utils.getExtendedPublicKey(secret)
  const r = littleEndian(crypto.getRandomValues(new Uint8Array(64))) % L
  const R = ed25519.Point.BASE.multiply(r).toBytes()
  const k = littleEndian(sha512(concat(R, pointBytes, message))) % L
  const S = new Uint8Array(32)
  for (let i = 0, n = (r + k * scalar) % L; i < 32; i++, n >>= 8n) S[i] = Number(n & 0xffn)
  return concat(R, S)
}

describe('nobody forges; a signature means one thing everywhere', () => {
  test('an entry signs its own text, its folder and path among it: replayed into another folder, path or time, it fails', async () => {
    const h = new TestHost({ now: () => T0 + MINUTE, origin: HOST })
    await taken(h, p0)
    const moved = (change: Partial<Fields>) => signEntry({ ...listing.fields, ...change }, new Uint8Array(0), () => listing.signature)
    for (const change of [{ path: 'listing/physics' }, { time: T0 + 1 }]) assert.deepEqual(await give(h, moved(change)), ['signature'], JSON.stringify(change))
    assert.equal(viewFolder(OTHER_FOLDER, [moved({ folder: OTHER_FOLDER })], T0).current.size, 0)
    // The profile entry's main signature is no use for another folder: its text names this folder, which is this main key.
    const elsewhere = signEntry({ ...p0.fields, folder: OTHER_FOLDER }, new Uint8Array(0), () => p0.signature)
    assert.equal(checkProfileSignature(elsewhere), false)
    assert.equal(viewFolder(OTHER_FOLDER, [elsewhere], T0).profile, null)
  })

  test('a second signature by the same key, with another nonce, checks, and is the same entry: the id is what was signed', async () => {
    const h = new TestHost({ now: () => T0 + MINUTE, origin: HOST })
    await taken(h, p0, listing)
    const again = signEntry(listing.fields, new Uint8Array(0), () => signAgain(phone.private.signing, listing.signed))
    assert.notDeepEqual(again.signature, listing.signature)
    assert.equal(check(phone.signing, listing.signed, again.signature), true)
    assert.equal(again.id, listing.id)
    assert.equal((await h.accept(again.bytes))[0]!.message, 'already here')
    assert.equal(viewFolder(FOLDER, [p0, listing, again], T0).current.size, 2)
  })
})

describe('a key that is not the main key, nor the key named', () => {
  test("another person's main key signs nothing for this folder: the folder id is the main key, so its signature fails here", async () => {
    const h = new TestHost({ now: () => T0 + MINUTE, origin: HOST })
    assert.notEqual(profileEntry(other, profileBody('own'), T0 + 1).fields.folder, FOLDER, 'its own profile entry names its own folder')
    const forged = profileEntry({ publicKey: main.publicKey, secretKey: other.secretKey }, profileBody('forged', { hosts: ['https://elsewhere.example'] }), T0 + 1)
    await taken(h, p0)
    assert.deepEqual(await give(h, forged), ['signature'])
    assert.equal(viewFolder(FOLDER, [p0, forged], T0 + MINUTE).profile?.id, p0.id)
  })

  test('an access key never writes the profile entry, so it never lists itself, adds a host or raises its rights; the main key signs only the profile entry', () => {
    assert.equal(code(() => signEntry({ ...p0.fields, key: PHONE }, new Uint8Array(0), () => new Uint8Array(1))), 'unlisted')
    const { key: _, ...unkeyed } = listing.fields
    assert.equal(code(() => signEntry(unkeyed as Fields, new Uint8Array(0), () => new Uint8Array(1))), 'key')
  })
})

describe('over real hosts', () => {
  let h1: TestHost
  let h2: TestHost
  before(async () => {
    ;[h1, h2] = await Promise.all([startHost({ now: () => T0 + MINUTE }), startHost({ now: () => T0 + MINUTE })])
  })
  after(() => Promise.all([h1.close(), h2.close()]))

  test('a deleted listing cannot be brought back by a host that still has the old version; two readers of different hosts see the same folder', async () => {
    const urls = [h1.url, h2.url]
    const p = profile(await giveNotes(main.secret, profileBody('calculus', { hosts: urls, keys: [listed(['read', 'write'])], extra: { folderKey: 1 } })), T0)
    await write(urls, [p, listing])
    const deleted = entry(asPhone, 'listing/maths', null, T0 + 1)
    await write([h1.url], [deleted])
    const fromH2 = await readFolder([h2.url], FOLDER, T0 + MINUTE)
    const fromH1 = await readFolder([h1.url], FOLDER, T0 + MINUTE)
    assert.equal(fromH2.current.get('listing/maths')?.id, deleted.id)
    assert.deepEqual([...fromH1.current.values()].map((e) => e.id).sort(), [...fromH2.current.values()].map((e) => e.id).sort())
  })

  test('a host holds no secret: no seed, main key secret, access key or folder key is in anything it holds', async () => {
    const held = hex.encode(concat(...h1.held(FOLDER).map((e) => e.bytes), ...h2.held(FOLDER).map((e) => e.bytes)))
    const text = new TextDecoder().decode(concat(...h1.held(FOLDER).map((e) => e.bytes)))
    for (const secret of [SEED, main.secret, main.secretKey.subarray(0, 32), phone.secret, phone.private.encryption, await folderKey(main.secret, 1)]) {
      assert.equal(held.includes(hex.encode(secret)), false)
      assert.equal(text.includes(b64u.encode(secret)), false)
    }
  })
})

describe('two profiles of one person', () => {
  test('nothing public repeats across them: folder ids, main keys and access keys all differ', async () => {
    const student = await mainKey(SEED, 'tutoring/student')
    const studentPhone = await accessKey(student.secret, PHONE)
    assert.notEqual(folderIdOf(student.publicKey), FOLDER)
    for (const k of ['signing', 'encryption'] as const) assert.notDeepEqual(studentPhone[k], phone[k])
  })
})

describe('an ended key', () => {
  test("FINDING: a stolen key's entries dated before its end still count for a reader that reads a host the folder does not name", async () => {
    // The owner ends the phone's key at T0 + 5, at the hosts the folder names. The thief, holding
    // it, signs a listing dated T0 + 4 and serves it from a host of its own.
    const both = profileBody('calculus', { keys: [listed(['write']), listed(['write'], laptop, LAPTOP)] })
    const ended = profile(await endKey(main.secret, both, PHONE, T0 + 5), T0 + 6)
    const backdated = entry(asPhone, 'listing/free', listingBody('free'), T0 + 4)
    const named = new TestHost({ now: () => T0 + MINUTE, origin: HOST })
    await taken(named, ended)
    assert.deepEqual(await give(named, backdated), ['unlisted'], 'a host the folder names refuses it')
    const reader: Entry[] = [...named.held(FOLDER), readEntry(backdated.bytes)]
    assert.equal(viewFolder(FOLDER, reader, T0 + MINUTE).current.get('listing/free')?.id, backdated.id, 'a reader that also reads the thief’s host counts it')
  })
})
