// The conversation test vectors. The keys are keys/'s: its test seed (bytes 00 01 … 1f), its profile
// tutoring/tutor's main key, access keys and knock key 1, pinned in keys/test/vectors.json and not
// repeated here; the conversation's key is bytes 20 21 … 3f. Signatures here are deterministic; the
// locked bytes of the item and the knock are made at random and pinned as made, so these never
// change unless the standard does. `node test/vectors.ts` prints them, keeping the pinned random
// parts; vectors.test.ts checks them against test/vectors.json, each with a second implementation.
// hosts/test/vectors.json has the entries'.

import { existsSync, readFileSync } from 'node:fs'
import { pathToFileURL } from 'node:url'
import { knockKey, lock, lockWith, sign } from '@foundationforest/keys'
import { sha256 } from '@noble/hashes/sha2.js'
import { addressOf, b64u, blocks, canonical, hex, knockIdOf, listRequest, readItem, readKnock, signText, utf8 } from './lib.ts'
import { FOLDER, PHONE, asPhone, main, phone } from './fixtures.ts'

export const TIME = 1_790_000_000_000 // 2026-09-21T13:33:20Z
/** The conversation vectors' key: bytes 20 21 … 3f. */
export const CONVERSATION_KEY = Uint8Array.from({ length: 32 }, (_, i) => 32 + i)
export const CONVERSATION_HOST = 'https://host-a.example'
const PINNED = new URL('./vectors.json', import.meta.url)

/** What the item and the knock lock: a message from the phone, signed text with its signature, and the knock it leaves at tutoring/tutor's own folder, canonical text with no signature. */
async function texts() {
  const address = await addressOf(CONVERSATION_KEY)
  const knockId = await knockIdOf(CONVERSATION_KEY, FOLDER)
  const message = signText({ v: 1, address, folder: FOLDER, key: PHONE, time: TIME, body: { text: 'see you at 5' } }, (bytes) => sign(phone, bytes))
  const knocked = canonical({ v: 1, host: CONVERSATION_HOST, conversationKey: b64u.encode(CONVERSATION_KEY) })
  return { address, knockId, message, knocked }
}

/** The locked bytes, as pinned; or new ones, for a first run. */
async function randomParts(t: Awaited<ReturnType<typeof texts>>): Promise<{ item: string; knock: string }> {
  const v = existsSync(PINNED) ? JSON.parse(readFileSync(PINNED, 'utf8')) : {}
  return {
    item: v.message?.lockedHex ?? hex.encode(await lockWith(CONVERSATION_KEY, t.message.bytes)),
    knock: v.knock?.lockedHex ?? hex.encode(await lock([(await knockKey(main.secret, 1)).encryption], utf8(t.knocked))),
  }
}

/** The vectors' item, knock and list request, made by the library from the pinned random parts. */
export async function vectorParts() {
  const t = await texts()
  const random = await randomParts(t)
  const item = readItem(blocks(utf8(canonical({ v: 1, address: t.address })), hex.decode(random.item)))
  const knock = readKnock(blocks(utf8(canonical({ v: 1, to: FOLDER, knock: t.knockId, count: 1 })), hex.decode(random.knock)))
  const list = listRequest(asPhone, TIME, 0)
  return { random, texts: t, item, knock, list }
}

export async function vectors() {
  const { random, texts: t, item, knock, list } = await vectorParts()
  return {
    note: "A conversation for keys/'s test seed and its profile tutoring/tutor (keys/test/vectors.json), with the key bytes 20 21 … 3f. Hex, but ids (base58), base64url in the texts, and times (ms). A value too long to read is given as its SHA-256. The locked bytes are random, pinned as made.",
    folder: FOLDER,
    keyHex: hex.encode(CONVERSATION_KEY),
    address: t.address,
    knockId: t.knockId,
    message: { text: item.text, inside: t.message.text, signatureHex: hex.encode(t.message.signature), lockedHex: random.item, bytesSha256: hex.encode(sha256(item.bytes)) },
    knock: { text: knock.text, inside: t.knocked, lockedHex: random.knock, bytesSha256: hex.encode(sha256(knock.bytes)) },
    listRequest: { text: list.text, signatureHex: hex.encode(list.signature), bytesHex: hex.encode(list.bytes) },
  }
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) console.log(JSON.stringify(await vectors(), null, 2))
