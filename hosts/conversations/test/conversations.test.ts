// Conversations as a reader takes them (conversations.ts): what an item locks, which item is the
// start, and which items count. No host here: the rows are given with the host's numbers and times.

import assert from 'node:assert/strict'
import { test } from 'node:test'
import { lockWith, newKey, openWith, sign } from '@foundationforest/keys'
import { b64u, utf8 } from './lib.ts'
import { canonical } from './lib.ts'
import { type Item, type ItemRow, addressOf, messageItem, openItem, readItem, startItem, viewConversation } from './lib.ts'
import { type Body, type Entry, profileEntry } from './lib.ts'
import { HostError } from './lib.ts'
import { LOCKED_FILE_TYPE } from './lib.ts'
import { lockFile } from './lib.ts'
import { listKey } from './lib.ts'
import { blocks, signText } from './lib.ts'
import { FOLDER, HOST, HOST_B, LAPTOP, MINUTE, OTHER_FOLDER, PHONE, STUDENT, T0, asLaptop, asPhone, asStudent, laptop, listed, other, phone, profile, student } from './fixtures.ts'

const K = newKey()
const MEMBERS = [FOLDER, OTHER_FOLDER]
const ALL = ['write-conversations', 'read-conversations'] as const
const tutorProfile = profile({ hosts: [HOST], keys: [listed([...ALL]), listed(['write'], laptop, LAPTOP)] as Body[] }, T0)
const studentProfile = profileEntry(other, { hosts: [HOST], keys: [listKey(student, STUDENT, [...ALL])] as unknown as Body[] }, T0)
const profiles = (...entries: Entry[]) => async (folder: string) => entries.find((e) => e.fields.folder === folder) ?? null
const both = profiles(tutorProfile, studentProfile)
const rows = (...items: Item[]): ItemRow[] => items.map((item, i) => ({ number: i + 1, time: T0 + i, item }))

/** An item made by hand: signed text, signed with `signWith`, locked with `key`. */
async function itemOf(key: Uint8Array, inside: { [key: string]: unknown }, signWith: (bytes: Uint8Array) => Uint8Array): Promise<Item> {
  const signed = signText(inside as never, signWith)
  return readItem(blocks(utf8(canonical({ v: 1, address: await addressOf(key) })), await lockWith(key, signed.bytes)))
}

test('an item names its conversation: locked again for another, it does not open there', async () => {
  const start = await startItem(asPhone, K, HOST, MEMBERS, T0)
  assert.equal((await openItem(start, K)).kind, 'start')
  // Someone who holds both keys moves the signed text to another conversation, at its address.
  const K2 = newKey()
  const signed = await openWith(K, start.locked)
  const moved = readItem(blocks(utf8(canonical({ v: 1, address: await addressOf(K2) })), await lockWith(K2, signed)))
  await assert.rejects(openItem(moved, K2), (err: HostError) => err.code === 'locked' && /another conversation/.test(err.message))
  // At another address, locked with its own key: it is not at that address.
  const relabelled = readItem(blocks(utf8(canonical({ v: 1, address: await addressOf(K2) })), start.locked))
  await assert.rejects(openItem(relabelled, K), (err: HostError) => err.code === 'locked')
  await assert.rejects(openItem(start, K2), (err: HostError) => err.code === 'locked')
})

test('the start is the first item that opens and is a start; a second start, and anything before the start, count for nothing', async () => {
  const early = await messageItem(asStudent, K, { text: 'before the start' }, T0)
  const start = await startItem(asPhone, K, HOST, MEMBERS, T0)
  const second = await startItem(asStudent, K, HOST, [OTHER_FOLDER], T0)
  const reply = await messageItem(asStudent, K, { text: 'hello' }, T0)
  const strange = readItem(blocks(utf8(canonical({ v: 1, address: await addressOf(K) })), await lockWith(newKey(), utf8('not this conversation’s'))))
  const view = await viewConversation(HOST, rows(early, strange, start, second, reply), K, both)
  assert.equal(view.start?.number, 3)
  assert.deepEqual(view.members, MEMBERS)
  assert.deepEqual(view.items.map((r) => r.number), [3, 5])
  assert.deepEqual([...view.ignored].sort(([a], [b]) => a - b), [[1, 'start'], [2, 'locked'], [4, 'start']])
})

test("the start's signature is checked: one another key signed counts for nothing, and nothing after it counts", async () => {
  const fields = { v: 1, address: await addressOf(K), host: HOST, folder: FOLDER, key: PHONE, time: T0, members: MEMBERS }
  const forged = await itemOf(K, fields, (bytes) => sign(student, bytes))
  const start = await startItem(asPhone, K, HOST, MEMBERS, T0)
  const view = await viewConversation(HOST, rows(forged, start, await messageItem(asStudent, K, { text: 'hello' }, T0)), K, both)
  assert.equal(view.start, null)
  assert.deepEqual([...view.ignored], [[1, 'signature'], [2, 'start'], [3, 'start']])
})

test('the start names its host, under its signature: read at another host, a copy counts for nothing; a start naming no host does not open', async () => {
  const start = await startItem(asPhone, K, HOST, MEMBERS, T0)
  const reply = await messageItem(asStudent, K, { text: 'hello' }, T0)
  const copy = await viewConversation(HOST_B, rows(start, reply), K, both)
  assert.equal(copy.start, null)
  assert.deepEqual([...copy.ignored], [[1, 'host'], [2, 'start']])
  assert.deepEqual((await viewConversation(`${HOST}/`, rows(start, reply), K, both)).items.map((r) => r.number), [1, 2], 'the same origin, spelled with a slash')
  const noHost = await itemOf(K, { v: 1, address: await addressOf(K), folder: FOLDER, key: PHONE, time: T0, members: MEMBERS }, (bytes) => sign(phone, bytes))
  await assert.rejects(openItem(noHost, K), (err: HostError) => err.code === 'locked')
  await assert.rejects(startItem(asPhone, K, 'https://host.example/path', MEMBERS, T0), (err: HostError) => err.code === 'locked')
})

test('an item counts only from a member, by a key its profile entry lists with write-conversations, its signature checked', async () => {
  const start = await startItem(asPhone, K, HOST, MEMBERS, T0)
  const alone = await startItem(asPhone, K, HOST, [FOLDER], T0)
  const byLaptop = await messageItem(asLaptop, K, { text: 'write, not write-conversations' }, T0)
  const forged = await itemOf(K, { v: 1, address: await addressOf(K), folder: FOLDER, key: LAPTOP, time: T0, body: { text: 'the phone signed it' } }, (bytes) => sign(phone, bytes))
  const fromStudent = await messageItem(asStudent, K, { text: 'hello' }, T0)
  const view = await viewConversation(HOST, rows(start, byLaptop, forged, fromStudent), K, both)
  assert.deepEqual(view.items.map((r) => r.number), [1, 4])
  assert.deepEqual([...view.ignored], [[2, 'unlisted'], [3, 'unlisted']])
  // A student who is no member; then one whose profile entry the reader cannot find.
  assert.deepEqual([...(await viewConversation(HOST, rows(alone, fromStudent), K, both)).ignored], [[2, 'member']])
  assert.deepEqual([...(await viewConversation(HOST, rows(start, fromStudent), K, profiles(tutorProfile))).ignored], [[2, 'unlisted']])
  // The same key named, another key's signature: the student's signature on a message naming the phone.
  const notPhone = await itemOf(K, { v: 1, address: await addressOf(K), folder: FOLDER, key: PHONE, time: T0, body: { text: 'hi' } }, (bytes) => sign(student, bytes))
  assert.deepEqual([...(await viewConversation(HOST, rows(start, notPhone), K, both)).ignored], [[2, 'signature']])
})

test('a message whose signed text already counts counts for nothing: a copy locked again with a fresh lock, the same words at a new time still count, a bad copy before the real one blocks nothing, and a reader of only the new items carries what it counted over', async () => {
  const start = await startItem(asPhone, K, HOST, MEMBERS, T0)
  const hello = await messageItem(asStudent, K, { text: 'hello' }, T0)
  // Opened and locked again by whoever holds the key: a fresh lock, the same signed text.
  const relocked = readItem(blocks(utf8(canonical({ v: 1, address: await addressOf(K) })), await lockWith(K, await openWith(K, hello.locked))))
  assert.notDeepEqual(relocked.locked, hello.locked)
  const reply = await messageItem(asPhone, K, { text: 'hi' }, T0 + 1)
  const again = await messageItem(asStudent, K, { text: 'hello' }, T0 + 2)
  const view = await viewConversation(HOST, rows(start, hello, reply, relocked, again), K, both)
  assert.deepEqual(view.items.map((r) => r.number), [1, 2, 3, 5])
  assert.deepEqual([...view.ignored], [[4, 'repeat']])
  // A copy of `hello` another key signed, placed before the real one: refused for its signature, it blocks nothing.
  const fields = { v: 1, address: await addressOf(K), folder: OTHER_FOLDER, key: STUDENT, time: T0, body: { text: 'hello' } }
  const forged = await itemOf(K, fields, (bytes) => sign(phone, bytes))
  const blocked = await viewConversation(HOST, rows(start, forged, hello), K, both)
  assert.deepEqual(blocked.items.map((r) => r.number), [1, 3])
  assert.deepEqual([...blocked.ignored], [[2, 'signature']])
  // Only the items after the cursor, with the view the reader had: the copy still counts for nothing.
  const first = await viewConversation(HOST, rows(start, hello, reply), K, both)
  const news: ItemRow[] = [{ number: 4, time: T0 + 3, item: relocked }, { number: 5, time: T0 + 4, item: again }]
  const next = await viewConversation(HOST, news, K, both, first)
  assert.deepEqual(next.items.map((r) => r.number), [1, 2, 3, 5])
  assert.deepEqual([...next.ignored], [[4, 'repeat']])
})

test("a message from an ended key counts only if the host took it at or before the key's end, whatever time it names", async () => {
  const end = T0 + 10 * MINUTE
  const { encryption: _, ...laptopKey } = listed([...ALL], laptop, LAPTOP)
  const ended = profile({ hosts: [HOST], keys: [listed([...ALL]), { ...laptopKey, end }] as Body[] }, end)
  const start = await startItem(asPhone, K, HOST, MEMBERS, T0)
  const before = await messageItem(asLaptop, K, { text: 'before the end' }, T0 + MINUTE)
  const after = await messageItem(asLaptop, K, { text: 'dated before the end, taken after' }, T0 + MINUTE)
  const taken: ItemRow[] = [
    { number: 1, time: T0, item: start },
    { number: 2, time: end, item: before },
    { number: 3, time: end + 1, item: after },
  ]
  const view = await viewConversation(HOST, taken, K, profiles(ended, studentProfile))
  assert.deepEqual(view.items.map((r) => r.number), [1, 2])
  assert.deepEqual([...view.ignored], [[3, 'unlisted']])
})

test("a message is signed with the key's 64-byte signature; the start's continues names the earlier conversation's host and key, and hands it to every member", async () => {
  const earlier = newKey()
  const start = await startItem(asPhone, K, HOST, MEMBERS, T0, { host: HOST, key: earlier })
  const opened = await openItem(start, K)
  assert.equal(opened.kind, 'start')
  assert.deepEqual(opened.kind === 'start' && opened.fields.continues, { host: HOST, conversationKey: b64u.encode(earlier) })
  const message = await messageItem(asStudent, K, { text: 'hello' }, T0)
  assert.equal((await openItem(message, K)).signed.signature.length, 64)
  const view = await viewConversation(HOST, rows(start, message), K, both)
  assert.deepEqual(view.items.map((r) => r.number), [1, 2])
})

test("a message's files: outside, locked files the host keeps; inside, their real types and keys; outside and inside must agree", async () => {
  const { file } = await lockFile(utf8('a photo'), 'image/png')
  const item = await messageItem(asStudent, K, { text: 'a photo' }, T0, { files: [file] })
  assert.deepEqual(item.fields.files, [{ sha256: file.sha256, type: LOCKED_FILE_TYPE, size: file.size }])
  const opened = await openItem(item, K)
  assert.deepEqual(opened.kind === 'message' && opened.fields.files, [file])
  const changed = readItem(blocks(utf8(canonical({ ...item.fields, files: [{ ...item.fields.files![0]!, size: file.size + 1 }] })), item.locked))
  await assert.rejects(openItem(changed, K), (err: HostError) => err.code === 'locked')
})
