// What it costs: the numbers in README.md, What it costs.
//
//   npm run measure
//
// Sizes are on the wire, for keys/'s test seed and its profile tutoring/tutor, a member whose profile
// entry lists one key with both conversation rights, and takes knocks. Each time runs six times: the
// first run is dropped, since it loads and warms the code, and the median of the other five is
// printed.

import { cpus } from 'node:os'
import { accessKey, knockKey, mainKey, newKey } from '@foundationforest/keys'
import { type Body, canonical, folderIdOf, giveNotes, listKey, listKnock, profileEntry } from '@foundationforest/hosts'
import { type ItemRow, checkWriter, flagsFor, knock, listRequest, messageItem, openItem, readItem, readKnock, startItem, unlockKnock, viewConversation } from '../src/index.ts'

const utf8 = (text: string): Uint8Array => new TextEncoder().encode(text)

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

console.log(`Node ${process.version}, ${cpus()[0]?.model}, ${cpus().length} cores\n`)
const member = profileEntry(main, await giveNotes(main.secret, { hosts: ['https://host-a.example'], label, knock: (await listKnock(main.secret, 1)) as Body, keys: [listKey(keys[0]!, ids[0]!, ['write-conversations', 'read-conversations']) as Body] }), T)
const otherFolder = folderIdOf((await mainKey(seed, 'tutoring/student')).publicKey)
const K = newKey()
const start = await startItem(writer, K, 'https://host-a.example', [folder, otherFolder], T)
const short = await messageItem(writer, K, { text: 'see you at 5' }, T)
const knocked = await knock(K, 'https://host-a.example', member)
const [flag] = await flagsFor(K, [folder])
const list = listRequest(writer, T)
/** A row of a page: the host's text, then two blocks, each with its 4-byte length. */
const rowOf = (host: object, bytes: Uint8Array | null) => 4 + utf8(canonical(host as never)).length + (bytes ? bytes.length : 8)
const size = (what: string, n: number) => console.log(`${what.padEnd(52)} ${String(n).padStart(8)} bytes`)
size('a short message', short.bytes.length)
size('the start, two members', start.bytes.length)
size('a knock', knocked.bytes.length)
size('a flag, as JSON in the request', utf8(JSON.stringify(flag)).length)
size('a list request', list.bytes.length)
size('a short message as a page row', rowOf({ number: 1, time: T }, short.bytes))
size('a knock as a list row, whole', rowOf({ time: T }, knocked.bytes))
size('a flagged knock as a list row, after that', rowOf({ knock: flag!.knock, flag: T }, null))
console.log('')

const knockSecrets = new Map([[1, (await knockKey(main.secret, 1)).secret]])
await median('making a short message: signed, locked', () => messageItem(writer, K, { text: 'see you at 5' }, T))
await median('opening it and checking its signature', async () => checkWriter((await openItem(readItem(short.bytes), K)).signed, member, T))
await median('making a knock: locked to a knock key', () => knock(K, 'https://host-a.example', member))
await median('opening a knock', () => unlockKnock(readKnock(knocked.bytes), knockSecrets))
await median('signing a list request', () => listRequest(writer, T))
const messages = await Promise.all(Array.from({ length: 99 }, (_, i) => messageItem(writer, K, { text: String(i) }, T)))
const rows: ItemRow[] = [start, ...messages].map((item, i) => ({ number: i + 1, time: T, item }))
await median('a view of a conversation of 100 items, from the wire', () => viewConversation('https://host-a.example', rows.map((r) => ({ ...r, item: readItem(r.item.bytes) })), K, async () => member))
process.exit(0)
