// Shared test fixtures: keys/'s test seed, its profile tutoring/tutor's main key and access keys, and
// ready-made bodies. Hosts derives no key itself: the keys come from keys/, as an app gets them.

import { readFileSync } from 'node:fs'
import { accessKey, mainKey } from '@foundationforest/keys'
import { hex } from '../src/bytes.ts'
import { type Body, type Entry, type Writer, folderIdOf, profileEntry } from '../src/entry.ts'
import { type ListedKey, type Right } from '../src/profile.ts'
import { listKey } from '../src/notes.ts'

/** keys/'s pinned vectors: its test seed (bytes 00 01 … 1f), its profiles, access keys, knock keys and folder keys. */
export const KEYS = JSON.parse(readFileSync(new URL('../../keys/test/vectors.json', import.meta.url), 'utf8'))
export const SEED = hex.decode(KEYS.seed)
export const LABEL = 'tutoring/tutor'
/** The person's main key for tutoring/tutor, and the folder at it. */
export const main = await mainKey(SEED, LABEL)
export const FOLDER = folderIdOf(main.publicKey)
/** Someone else's main key, and folder. */
export const other = await mainKey(new Uint8Array(32).fill(7), 'tutoring/student')
export const OTHER_FOLDER = folderIdOf(other.publicKey)

/** The student's one access key, and the student writing with it. */
export const STUDENT = '5'.repeat(32)
export const student = await accessKey(other.secret, STUDENT)
export const asStudent: Writer = { folder: OTHER_FOLDER, id: STUDENT, key: student }

/** keys/'s two pinned access keys of tutoring/tutor: a phone's and a laptop's. */
export const [PHONE, LAPTOP] = KEYS.accessKeys.map((k: { id: string }) => k.id) as [string, string]
export const phone = await accessKey(main.secret, PHONE)
export const laptop = await accessKey(main.secret, LAPTOP)
export const asPhone: Writer = { folder: FOLDER, id: PHONE, key: phone }
export const asLaptop: Writer = { folder: FOLDER, id: LAPTOP, key: laptop }

export const HOST = 'https://host-a.example'
export const HOST_B = 'https://host-b.example'

export const T0 = Date.UTC(2026, 9, 2, 12, 0, 0)
export const MINUTE = 60_000
export const DAY = 86_400_000

/** A listed key: the phone's unless another is given. */
export const listed = (rights: Right[], key = phone, id = PHONE): ListedKey => listKey(key, id, rights)

/**
 * A profile entry's body: hosts, the keys given, and `subjects`, a field a market adds, which tells
 * one version from another.
 */
export const profileBody = (subject: string, options: { hosts?: string[]; keys?: ListedKey[]; extra?: Body } = {}): Body => ({
  hosts: options.hosts ?? [HOST],
  ...(options.keys && { keys: options.keys as Body[] }),
  subjects: [subject],
  ...options.extra,
})

/** The profile entry for tutoring/tutor's folder, signed by its main key. */
export const profile = (body: Body | null, time: number): Entry => profileEntry(main, body, time)

// A listing's and a review's fields are the market's, not the standard's: these tests need only
// bodies that differ, so `about` stands in for them.
export const listingBody = (about: string): Body => ({ about })
