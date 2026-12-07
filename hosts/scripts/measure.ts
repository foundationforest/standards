// What it costs: the numbers in README.md, What it costs.
//
//   npm run measure
//
// Sizes are of entries on the wire, for keys/'s test seed and its profile tutoring/tutor. Each time
// runs six times: the first run is dropped, since it loads and warms the code, and the median of the
// other five is printed. "Raw" is what the same profile entry would weigh with its public keys and
// notes as bytes beside the text instead of base64url in it: the text loses those values and their
// quotes, and the bytes and a length for each go beside it. A conversation's numbers are for a
// member whose profile entry lists one key with both conversation rights, and takes knocks.

import { cpus } from 'node:os'
import { accessKey, folderKey, knockKey, mainKey, mainKeyProof, newKey, sign } from '@foundationforest/keys'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { utf8 } from '../src/bytes.ts'
import { canonical } from '../src/canonical.ts'
import { type ItemRow, checkWriter, messageItem, openItem, readItem, startItem, viewConversation } from '../src/conversations.ts'
import { type Body, type Entry, checkProfileSignature, checkSignedBy, entry, folderIdOf, profileEntry, readEntry } from '../src/entry.ts'
import { flagsFor, knock, listRequest, readKnock, unlockKnock } from '../src/knocks.ts'
import { lockedEntry } from '../src/locked.ts'
import { endKey, giveNotes, listKey, listKnock } from '../src/notes.ts'
import { MAIN_KEY_PROOF_PATH, mainKeyProofBody, profileOf } from '../src/proofs.ts'
import { viewFolder } from '../src/view.ts'

const here = dirname(fileURLToPath(import.meta.url))
const artifacts = { wasm: join(here, '../../keys/proof/setup/main-key.wasm'), zkey: join(here, '../../keys/proof/setup/main-key.zkey') }
const seed = Uint8Array.from({ length: 32 }, (_, i) => i)
const label = 'tutoring/tutor'
const T = 1_790_000_000_000
const main = await mainKey(seed, label)
const folder = folderIdOf(main.publicKey)
const ids = ['000102030405060708090a0b0c0d0e0f', 'ffeeddccbbaa99887766554433221100', '0f0e0d0c0b0a09080706050403020100']
const keys = await Promise.all(ids.map((id) => accessKey(main.secret, id)))
const writer = { folder, id: ids[0]!, key: keys[0]! }

async function median<T>(what: string, run: () => T | Promise<T>): Promise<T> {
  const times: number[] = []
  let last!: T
  for (let i = 0; i < 6; i++) {
    const start = performance.now()
    last = await run()
    times.push(performance.now() - start)
  }
  const five = times.slice(1).sort((a, b) => a - b)
  console.log(`${what.padEnd(52)} ${five[2]!.toFixed(five[2]! < 10 ? 2 : 0).padStart(8)} ms`)
  return last
}

/** The bytes saved if every base64url value in the profile entry's keys, and its main key, went beside the text as bytes. */
function rawSaving(e: Entry): number {
  const values = [e.fields.main!, ...((e.fields.body?.keys ?? []) as Array<Record<string, string>>).flatMap((k) => [k.signing, k.small, k.encryption, k.note].filter((v): v is string => v !== undefined))]
  // Each value leaves the text with its quotes; its bytes, and 4 bytes of length, go beside it.
  return values.reduce((n, v) => n + v.length + 2 - (Math.floor((v.length * 3) / 4) + 4), 0)
}

const profileWith = async (count: number, ended = 0): Promise<Entry> => {
  let body: Body = { hosts: ['https://host-a.example', 'https://host-b.example'], label, folderKey: 1, keys: keys.slice(0, count + ended).map((k, i) => listKey(k, ids[i]!, ['read', 'write'])) as Body[] }
  body = await giveNotes(main.secret, body)
  for (let i = count; i < count + ended; i++) body = await endKey(main.secret, body, ids[i]!, T)
  return profileEntry(main, body, T)
}

console.log(`Node ${process.version}, ${cpus()[0]?.model}, ${cpus().length} cores\n`)
const smallest = entry(writer, 'a', null, T)
const listing = entry(writer, 'listing/maths', { about: 'calculus, 30 an hour' }, T)
const one = await profileWith(1)
const two = await profileWith(2)
const oneAndEnded = await profileWith(1, 1)
const locked = await lockedEntry(writer, 'notes/lesson', { text: 'chapter 4' }, T, { count: 1, key: await folderKey(main.secret, 1) })
const proof = await mainKeyProof(seed, label, main.publicKey, artifacts)
const proofEntry = entry(writer, MAIN_KEY_PROOF_PATH, mainKeyProofBody(proof), T)
const row = (what: string, e: Entry, raw = false) => console.log(`${what.padEnd(52)} ${String(e.bytes.length).padStart(8)} bytes${raw ? `   raw: ${e.bytes.length - rawSaving(e)} (${((rawSaving(e) / e.bytes.length) * 100).toFixed(1)}% less)` : ''}`)
row('the smallest entry (a delete at a one-letter path)', smallest)
row('a listing, a short body', listing)
row('a locked entry, a short body', locked)
row('the profile entry, one access key', one, true)
row('the profile entry, two access keys', two, true)
row('the profile entry, one live key and one ended', oneAndEnded, true)
row('the main key proof entry', proofEntry)
console.log(`${'each more live key in the profile entry'.padEnd(52)} ${String(two.bytes.length - one.bytes.length).padStart(8)} bytes`)
console.log(`${'each more ended key in the profile entry'.padEnd(52)} ${String(oneAndEnded.bytes.length - one.bytes.length).padStart(8)} bytes\n`)

await median('signing the profile entry, two keys', () => profileEntry(main, two.fields.body!, T))
await median('reading it off the wire', () => readEntry(two.bytes))
await median("checking it: the main key's signature", () => checkProfileSignature(two))
await median('signing a listing', () => sign(keys[0]!, listing.signed))
await median("checking it: the access key's full signature", () => checkSignedBy(listing, keys[0]!.signing))
const many = Array.from({ length: 100 }, (_, i) => entry(writer, `listing/${i}`, { about: String(i) }, T))
const p = profileEntry(main, { hosts: ['https://host-a.example'], label, profileId: proof.id, keys: [listKey(keys[0]!, ids[0]!, ['write']) as Body] }, T)
// A fresh copy of each entry each run, so no signature check is remembered from the run before.
await median('a view of a folder of 100 entries, from the wire', () => viewFolder(folder, [p, ...many].map((e) => readEntry(e.bytes)), T))
await median('the profile id a folder shows, its proof checked', () => profileOf(viewFolder(folder, [p, proofEntry].map((e) => readEntry(e.bytes)), T)))

// Conversations, knocks and flags.
console.log('')
const member = profileEntry(main, await giveNotes(main.secret, { hosts: ['https://host-a.example'], label, knock: (await listKnock(main.secret, 1)) as Body, keys: [listKey(keys[0]!, ids[0]!, ['write-conversations', 'read-conversations']) as Body] }), T)
const otherFolder = folderIdOf((await mainKey(seed, 'tutoring/student')).publicKey)
const K = newKey()
const start = await startItem(writer, K, [folder, otherFolder], T)
const short = await messageItem(writer, K, { text: 'see you at 5' }, T)
const full = await messageItem(writer, K, { text: 'see you at 5' }, T, { full: true })
const knocked = await knock(writer, K, 'https://host-a.example', member, T)
const [flag] = await flagsFor(K, [folder])
const list = listRequest(writer, T)
/** A row of a page: the host's text, then two blocks, each with its 4-byte length. */
const rowOf = (host: object, bytes: Uint8Array | null) => 4 + utf8(canonical(host as never)).length + (bytes ? bytes.length : 8)
const size = (what: string, n: number) => console.log(`${what.padEnd(52)} ${String(n).padStart(8)} bytes`)
size('a short message, small signature', short.bytes.length)
size('the same message, full signature', full.bytes.length)
size('the start, two members', start.bytes.length)
size('a knock', knocked.bytes.length)
size('a flag, as JSON in the request', utf8(JSON.stringify(flag)).length)
size('a list request', list.bytes.length)
size('a short message as a page row', rowOf({ number: 1, time: T }, short.bytes))
size('a knock as a list row, whole', rowOf({ time: T }, knocked.bytes))
size('a flagged knock as a list row, after that', rowOf({ knock: flag!.knock, flag: T }, null))
console.log('')

const knockSecrets = new Map([[1, (await knockKey(main.secret, 1)).secret]])
await median('making a short message: small signature, locked', () => messageItem(writer, K, { text: 'see you at 5' }, T))
await median('opening it and checking its small signature', async () => checkWriter((await openItem(readItem(short.bytes), K)).signed, member, T, false))
await median('making it with a full signature', () => messageItem(writer, K, { text: 'see you at 5' }, T, { full: true }))
await median('opening it and checking its full signature', async () => checkWriter((await openItem(readItem(full.bytes), K)).signed, member, T, false))
await median('making a knock: full signature, locked to a knock key', () => knock(writer, K, 'https://host-a.example', member, T))
await median('opening a knock and checking its signature', async () => checkWriter((await unlockKnock(readKnock(knocked.bytes), knockSecrets)).signed, member, T, true))
await median('signing a list request', () => listRequest(writer, T))
const messages = await Promise.all(Array.from({ length: 99 }, (_, i) => messageItem(writer, K, { text: String(i) }, T)))
const rows: ItemRow[] = [start, ...messages].map((item, i) => ({ number: i + 1, time: T, item }))
await median('a view of a conversation of 100 items, from the wire', () => viewConversation(rows.map((r) => ({ ...r, item: readItem(r.item.bytes) })), K, async () => member))
await (globalThis as { curve_bn128?: { terminate(): Promise<void> } }).curve_bn128?.terminate()
process.exit(0)
