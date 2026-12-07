// Locked entries and notes: what a key is handed, what it opens, what anyone else sees, and what
// ending a key does and does not take away.

import assert from 'node:assert/strict'
import { test } from 'node:test'
import { folderKey, knockKey, lockWith, sign } from '@foundationforest/keys'
import { canonical } from '../src/canonical.ts'
import { utf8 } from '../src/bytes.ts'
import { type Fields, signEntry } from '../src/entry.ts'
import { LOCKED_FILE_TYPE } from '../src/files.ts'
import { lockFile, lockedEntry, openEntry, openFile } from '../src/locked.ts'
import { endKey, giveNotes, openNote } from '../src/notes.ts'
import { keysOf } from '../src/profile.ts'
import { FOLDER, LAPTOP, MINUTE, PHONE, T0, asLaptop, asPhone, laptop, listed, main, phone, profile, profileBody } from './fixtures.ts'
import { give, taken } from './helpers.ts'
import { TestHost } from '../src/test-host.ts'

const key1 = await folderKey(main.secret, 1)
const key2 = await folderKey(main.secret, 2)
const code = async (p: Promise<unknown>) => p.then(() => 'ok', (err) => (err as { code?: string }).code)
const noteOf = (body: Fields['body'], id: string) => keysOf(body).find((k) => k.id === id)!.note

test('notes: a key with read holds every folder key, one with read-conversations every knock secret, one with neither no note', async () => {
  const body = await giveNotes(main.secret, profileBody('x', { keys: [listed(['read', 'write', 'read-conversations']), listed(['write'], laptop, LAPTOP)], extra: { folderKey: 2, knock: { count: 2 } } }))
  const opened = await openNote(phone, noteOf(body, PHONE)!)
  assert.deepEqual([...opened.folderKeys], [[1, key1], [2, key2]])
  assert.deepEqual([...opened.knockKeys], [[1, (await knockKey(main.secret, 1)).secret], [2, (await knockKey(main.secret, 2)).secret]])
  assert.equal(noteOf(body, LAPTOP), undefined)
  assert.equal(await code(openNote(laptop, noteOf(body, PHONE)!)), 'locked', 'a note is locked to its own key alone')
})

test('a locked entry: a host checks its signature and sees its path, time and size; a key with read opens its body and files', async () => {
  const h = new TestHost({ now: () => T0 + MINUTE, origin: 'https://host-a.example' })
  const p = profile(await giveNotes(main.secret, profileBody('x', { keys: [listed(['read', 'write'])], extra: { folderKey: 1 } })), T0)
  const photo = utf8('a photo of the whiteboard')
  const { file, bytes: lockedPhoto } = await lockFile(photo, 'image/jpeg')
  const e = await lockedEntry(asPhone, 'notes/lesson', { text: 'chapter 4' }, T0, { count: 1, key: key1 }, [file])
  await taken(h, p, e)
  assert.equal(e.fields.body, undefined)
  assert.equal(e.fields.locked, 1)
  assert.deepEqual(e.fields.files, [{ sha256: file.sha256, type: LOCKED_FILE_TYPE, size: lockedPhoto.length }])
  assert.equal(e.text.includes('chapter'), false)
  assert.equal(await h.upload(file.sha256, LOCKED_FILE_TYPE, lockedPhoto).then((a) => a.ok), true)
  // A reader with the phone's key: its note, then the entry, then the file.
  const { folderKeys } = await openNote(phone, noteOf(h.view(FOLDER).profile!.fields.body, PHONE)!)
  const opened = await openEntry(e, folderKeys)
  assert.deepEqual(opened.body, { text: 'chapter 4' })
  assert.equal(opened.files![0]!.type, 'image/jpeg')
  assert.deepEqual(await openFile(opened.files![0]!, lockedPhoto), photo)
  assert.equal(await code(openFile(opened.files![0]!, photo)), 'locked', 'other bytes')
})

test('a locked entry opens only as signed: other locked bytes fail the signature, another key or count does not open it, and its files must be the ones named', async () => {
  const e = await lockedEntry(asPhone, 'notes/a', { text: 'a' }, T0, { count: 1, key: key1 })
  const h = new TestHost({ now: () => T0 + MINUTE, origin: 'https://host-a.example' })
  await taken(h, profile(profileBody('x', { keys: [listed(['read', 'write'])], extra: { folderKey: 1 } }), T0))
  const swapped = signEntry(e.fields, await lockWith(key1, utf8(canonical({ body: { text: 'b' } }))), () => e.signature)
  assert.deepEqual(await give(h, swapped), ['signature'], 'the signature covers the locked bytes')
  assert.equal(await code(openEntry(e, new Map([[2, key2]]))), 'locked', 'no key of its count')
  assert.equal(await code(openEntry(e, new Map([[1, key2]]))), 'locked', 'the wrong key')
  // Files inside that the text does not name.
  const { file } = await lockFile(utf8('x'), 'image/png')
  const inside = await lockWith(key1, utf8(canonical({ body: { text: 'c' }, files: [file] })))
  const fields: Fields = { v: 1, folder: FOLDER, path: 'notes/c', time: T0, key: PHONE, locked: 1 }
  const mismatched = signEntry(fields, inside, (bytes) => sign(phone, bytes))
  assert.equal(await code(openEntry(mismatched, new Map([[1, key1]]))), 'locked')
})

test('ending a key moves the folder on to the next folder key: the ended key keeps what it could open, and opens nothing new; old entries are not locked again', async () => {
  const p0 = await giveNotes(main.secret, profileBody('x', { keys: [listed(['read', 'write']), listed(['read', 'write'], laptop, LAPTOP)], extra: { folderKey: 1 } }))
  const laptopKeys = (await openNote(laptop, noteOf(p0, LAPTOP)!)).folderKeys
  const before = await lockedEntry(asLaptop, 'notes/a', { text: 'before' }, T0, { count: 1, key: key1 })
  const p1 = await endKey(main.secret, p0, LAPTOP, T0 + 1)
  assert.equal(p1.folderKey, 2)
  const ended = keysOf(p1).find((k) => k.id === LAPTOP)!
  assert.equal(ended.end, T0 + 1)
  assert.equal(ended.encryption ?? ended.note, undefined, 'its encryption key and note go')
  const phoneKeys = (await openNote(phone, noteOf(p1, PHONE)!)).folderKeys
  assert.deepEqual([...phoneKeys.keys()], [1, 2])
  const afterEnd = await lockedEntry(asPhone, 'notes/b', { text: 'after' }, T0 + 2, { count: 2, key: phoneKeys.get(2)! })
  assert.deepEqual((await openEntry(before, laptopKeys)).body, { text: 'before' }, 'what a key could open, it keeps')
  assert.equal(await code(openEntry(afterEnd, laptopKeys)), 'locked')
  assert.deepEqual((await openEntry(before, phoneKeys)).body, { text: 'before' })
})
