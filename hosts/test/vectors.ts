// The standard's test vectors. The keys are keys/'s: its test seed (bytes 00 01 … 1f), its profile
// tutoring/tutor's main key, access keys, knock key 1 and folder key 1, pinned in
// keys/test/vectors.json and not repeated here. Signatures here are deterministic; the two parts made
// at random, the phone's note and the locked entry's locked bytes, are pinned as made, so these never
// change unless the standard does. `node test/vectors.ts` prints them, keeping the pinned random
// parts; vectors.test.ts checks them against test/vectors.json, each with a second implementation.

import { existsSync, readFileSync } from 'node:fs'
import { pathToFileURL } from 'node:url'
import { folderKey, knockKey, lockWith, sign } from '@foundationforest/keys'
import { sha256 } from '@noble/hashes/sha2.js'
import { b64u, concat, hex, u32, utf8 } from '../src/bytes.ts'
import { canonical } from '../src/canonical.ts'
import { type Body, type Entry, type Fields, entry, signEntry } from '../src/entry.ts'
import { fileOf } from '../src/files.ts'
import { makeNote } from '../src/notes.ts'
import { FOLDER, KEYS, LAPTOP, LABEL, PHONE, asPhone, laptop, listed, main, phone, profile } from './fixtures.ts'

export const TIME = 1_790_000_000_000 // 2026-09-21T13:33:20Z
/** The file vector's bytes: the 26 letters, as text/plain. */
export const LETTERS = utf8('abcdefghijklmnopqrstuvwxyz')
const PINNED = new URL('./vectors.json', import.meta.url)

/** The parts made at random, as pinned; or new ones, for a first run. */
async function randomParts(): Promise<{ note: string; locked: string }> {
  if (existsSync(PINNED)) {
    const v = JSON.parse(readFileSync(PINNED, 'utf8'))
    return { note: v.profileEntry.note, locked: v.lockedEntry.lockedHex }
  }
  const folder1 = await folderKey(main.secret, 1)
  return {
    note: await makeNote(phone.encryption, { folderKeys: new Map([[1, folder1]]), knockKeys: new Map() }),
    locked: hex.encode(await lockWith(folder1, utf8(canonical({ body: { text: 'chapter 4' } })))),
  }
}

/**
 * The profile entry: two hosts; the profile id and label; knock key 1; folder key 1; a start; the
 * phone's key, live, with read and write and its note; the laptop's, ended, with no encryption key.
 */
export async function profileVectorBody(note: string): Promise<Body> {
  const { encryption: _, ...laptopKey } = listed(['write'], laptop, LAPTOP)
  return {
    hosts: ['https://host-a.example', 'https://host-b.example'],
    label: LABEL,
    profileId: KEYS.profiles.find((p: { label: string }) => p.label === LABEL).id,
    knock: { count: 1, key: b64u.encode((await knockKey(main.secret, 1)).encryption) },
    folderKey: 1,
    start: TIME - 1000,
    keys: [{ ...listed(['read', 'write']), note }, { ...laptopKey, end: TIME - 500 }] as Body[],
  }
}

const describe = (e: Entry) => ({ text: e.text, signatureSha256: hex.encode(sha256(e.signature)), bytesSha256: hex.encode(sha256(e.bytes)), id: e.id })

/** The vectors' entries, made by the library from the pinned random parts. */
export async function vectorEntries() {
  const random = await randomParts()
  const p = profile(await profileVectorBody(random.note), TIME)
  const listing = entry(asPhone, 'listing/maths', { about: 'calculus, 30 an hour' }, TIME, [fileOf(LETTERS, 'text/plain')])
  const deleted = entry(asPhone, 'listing/maths', null, TIME + 1)
  const lockedFields: Fields = { v: 1, folder: FOLDER, path: 'notes/lesson', time: TIME, key: PHONE, locked: 1 }
  const locked = signEntry(lockedFields, hex.decode(random.locked), (bytes) => sign(phone, bytes))
  return { random, profile: p, listing, deleted, locked }
}

export async function vectors() {
  const { random, profile: p, listing, deleted, locked } = await vectorEntries()
  return {
    note: "Entries for keys/'s test seed and its profile tutoring/tutor (keys/test/vectors.json). Hex, but ids (base58), base64url in the texts, and times (ms). A value too long to read is given as its SHA-256. The phone's note and the locked bytes are random, pinned as made.",
    folder: FOLDER,
    profileEntry: { ...describe(p), note: random.note, noteHolds: canonical({ folderKeys: [{ count: 1, key: b64u.encode(hex.decode(KEYS.folderKeys[0].key)) }] }) },
    listing: { ...describe(listing), file: { text: new TextDecoder().decode(LETTERS), sha256: hex.encode(sha256(LETTERS)) } },
    deleted: describe(deleted),
    lockedEntry: { ...describe(locked), lockedHex: random.locked, holds: canonical({ body: { text: 'chapter 4' } }) },
    framing: { textLength: hex.encode(u32(deleted.text.length)), signedHex: hex.encode(concat(u32(utf8(deleted.text).length), utf8(deleted.text), u32(0))) },
  }
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) console.log(JSON.stringify(await vectors(), null, 2))
