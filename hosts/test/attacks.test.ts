// Trying hard to break each promise. Every test names the promise and says what was tried; a test
// that shows an attack succeeding says so in its name (FINDING), and README.md lists it as a limit.
// Other attack tests live next to the code they attack: host.test.ts, view.test.ts, locked.test.ts,
// proofs.test.ts.

import assert from 'node:assert/strict'
import { after, before, describe, test } from 'node:test'
import { accessKey, check, folderKey, mainKey } from '@foundationforest/keys'
import { b64u, concat, hex } from '../src/bytes.ts'
import { readFolder, write } from '../src/client.ts'
import { type Entry, type Fields, entry, folderIdOf, profileEntry, readEntry, signEntry } from '../src/entry.ts'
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

// The P-384 group's order, and the ECDSA part of a full signature in DER read and written by hand.
const P384_N = 0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973n
const ML_DSA_87_SIGNATURE = 4627
function otherSpelling(signature: Uint8Array): Uint8Array {
  const der = signature.subarray(ML_DSA_87_SIGNATURE)
  const int = (at: number) => ({ value: BigInt('0x' + hex.encode(der.subarray(at + 2, at + 2 + der[at + 1]!))), end: at + 2 + der[at + 1]! })
  const r = int(2)
  const s = int(r.end)
  const enc = (n: bigint) => {
    let bytes = hex.decode(n.toString(16).padStart(Math.ceil(n.toString(16).length / 2) * 2, '0'))
    if (bytes[0]! & 0x80) bytes = concat(Uint8Array.of(0), bytes)
    return concat(Uint8Array.of(2, bytes.length), bytes)
  }
  const body = concat(enc(r.value), enc(P384_N - s.value))
  return concat(signature.subarray(0, ML_DSA_87_SIGNATURE), Uint8Array.of(0x30, body.length), body)
}

describe('nobody forges; a signature means one thing everywhere', () => {
  test('an entry signs its own text, its folder and path among it: replayed into another folder, path or time, it fails', async () => {
    const h = new TestHost({ now: () => T0 + MINUTE, origin: HOST })
    await taken(h, p0)
    const moved = (change: Partial<Fields>) => signEntry({ ...listing.fields, ...change }, new Uint8Array(0), () => listing.signature)
    for (const change of [{ path: 'listing/physics' }, { time: T0 + 1 }]) assert.deepEqual(await give(h, moved(change)), ['signature'], JSON.stringify(change))
    assert.equal(viewFolder(OTHER_FOLDER, [moved({ folder: OTHER_FOLDER })], T0).current.size, 0)
    // The profile entry's main signature is no use for another folder: its text names this folder and this main key.
    assert.equal(code(() => signEntry({ ...p0.fields, folder: OTHER_FOLDER }, new Uint8Array(0), () => p0.signature)), 'key')
  })

  test("a second spelling of the full signature's ECDSA part checks, and is the same entry: the id is what was signed", async () => {
    const h = new TestHost({ now: () => T0 + MINUTE, origin: HOST })
    await taken(h, p0, listing)
    const respelled = signEntry(listing.fields, new Uint8Array(0), () => otherSpelling(listing.signature))
    assert.notDeepEqual(respelled.signature, listing.signature)
    assert.equal(check(phone.signing, listing.signed, respelled.signature), true)
    assert.equal(respelled.id, listing.id)
    assert.equal((await h.accept(respelled.bytes))[0]!.message, 'already here')
    assert.equal(viewFolder(FOLDER, [p0, listing, respelled], T0).current.size, 2)
  })
})

describe('a key that is not the main key, nor the key named', () => {
  test("another person's main key signs nothing for this folder: naming its own key, its fingerprint is not the folder id; naming this one, its signature fails", async () => {
    const h = new TestHost({ now: () => T0 + MINUTE, origin: HOST })
    const own: Fields = { ...p0.fields, main: b64u.encode(other.publicKey) }
    assert.equal(code(() => signEntry(own, new Uint8Array(0), () => new Uint8Array(1))), 'key')
    const forged = profileEntry({ publicKey: main.publicKey, secretKey: other.secretKey }, profileBody('forged', { hosts: ['https://elsewhere.example'] }), T0 + 1)
    await taken(h, p0)
    assert.deepEqual(await give(h, forged), ['signature'])
    assert.equal(viewFolder(FOLDER, [p0, forged], T0 + MINUTE).profile?.id, p0.id)
  })

  test('an access key never writes the profile entry, so it never lists itself, adds a host or raises its rights; the main key signs only the profile entry', () => {
    const { main: _, ...access } = p0.fields
    assert.equal(code(() => signEntry({ ...access, key: PHONE }, new Uint8Array(0), () => new Uint8Array(1))), 'unlisted')
    assert.equal(code(() => signEntry({ ...listing.fields, key: undefined, main: b64u.encode(main.publicKey) } as Fields, new Uint8Array(0), () => new Uint8Array(1))), 'key')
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
    for (const k of ['signing', 'small', 'encryption'] as const) assert.notDeepEqual(studentPhone[k], phone[k])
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
