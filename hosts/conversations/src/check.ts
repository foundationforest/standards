// The host check, with conversations: hosts' checks (`@foundationforest/hosts/check`), then the
// six requests conversations adds, with the same folders, on the same host: items and the
// conversation's read, knocks, flags, and the list and remove requests. Run against a host's origin,
// it shows the host answers all eleven requests. What a host refuses by its own choice stops a check,
// unchecked, as in hosts' check; so does a 503.

import { newAccessKeyId, newKey, sign } from '@foundationforest/keys'
import { ENTRIES_TYPE, type Json, LOCKED_FILE_TYPE, MAX_FUTURE_MS, blocks, canonical, fetchFile, folderIdOf, knockOf, listKnock, lockFile, openFile, openNote, profileEntry } from '@foundationforest/hosts'
import { type Case, type CheckOptions, type Checker, type Folder, type HostCheck, MINUTE, Unchecked, checker, expect, hostChecks } from '@foundationforest/hosts/check'
import { base58, hex } from '@scure/base'
import { listKnocks, openKnock, profileAt, readItems } from './client.ts'
import { addressOf, messageItem, openItem, startItem, viewConversation } from './conversations.ts'
import { type Knock, REQUEST_WINDOW_MS, knock, listRequest, removeRequest } from './knocks.ts'
import { signText } from './signed.ts'

export { CHECK_LABELS, type CheckOptions, type HostCheck } from '@foundationforest/hosts/check'

const utf8 = (text: string): Uint8Array => new TextEncoder().encode(text)

/** Each check, run against the host at `url`, in order: hosts' (hostChecks), then conversations' (conversationChecks). */
export async function checkHost(url: string, options: CheckOptions = {}): Promise<HostCheck[]> {
  const c = await checker(url, options)
  if (!('run' in c)) return c
  await hostChecks(c)
  await conversationChecks(c)
  return c.results
}

/** Conversations' checks, in order, with hosts' checker, after hosts' checks, whose first starts the folders these write from: items, a locked file, knocks, flags, and the list and remove requests. */
export async function conversationChecks(c: Checker): Promise<void> {
  const { host, type, a, b, nobody, stranger, reach, hostFetch, run, needsFolders, time, send, take, refuses, put, profile, newKeyFor, start } = c

  /** Signed requests to list or remove knocks the host refuses, each answered 400 with its code. */
  const refusesRequests = async (path: string, cases: Case[]) => {
    for (const [body, code, what] of cases) {
      const res = await hostFetch(`${host}${path}`, { method: 'POST', headers: { 'content-type': ENTRIES_TYPE }, body: new Uint8Array(body) })
      const answer = (await res.json().catch(() => ({}))) as { ok?: boolean; error?: string }
      expect(res.status === 400 && answer.ok === false && answer.error === code, `${what}: answered ${res.status} ${answer.error ?? ''}, not 400 ${code}`)
    }
  }
  /** The knock secrets a folder's writer holds, from its note. */
  const knockKeys = async (f: Folder) => {
    const note = (f.body.keys as Array<{ id: string; note?: string }>).find((k) => k.id === f.writer.id)?.note
    expect(note !== undefined, 'the key with read-conversations has no note')
    return (await openNote(f.writer.key as { private: { encryption: Uint8Array } }, note)).knockKeys
  }
  const knockCount = (f: Folder) => knockOf(f.body)!.count
  const leave = (k: Knock, what: string) => take('/v1/knocks', k.bytes, what)
  const flag = (to: string, id: string) => send('/v1/flags', utf8(JSON.stringify([{ to, knock: id }])), { type: 'application/json', pay: false })

  // The conversation the checks share: a starts it, with b; both are members.
  const conversation = newKey()
  let started = false
  const startConversation = async () => {
    if (started) return
    await take('/v1/items', (await startItem(a.writer, conversation, host, [a.id, b.id], time())).bytes, 'a conversation’s start')
    started = true
  }

  await run('takes items, numbers each conversation’s from 1 in the order taken, takes the same item again, and serves them after a cursor', async () => {
    needsFolders()
    const address = await addressOf(conversation)
    const first = await startItem(a.writer, conversation, host, [a.id, b.id], time())
    const one = await take('/v1/items', first.bytes, 'a conversation’s start')
    started = true
    const reply = await messageItem(b.writer, conversation, { text: 'one' }, time())
    const two = await take('/v1/items', reply.bytes, 'a message')
    expect(one.number === 1 && two.number === 2, `a new conversation’s first two items were numbered ${one.number} and ${two.number}, not 1 and 2`)
    const again = await send('/v1/items', first.bytes)
    expect(again.ok && again.number === 1, `the same item again: answered ${again.ok ? `number ${again.number}` : again.error}, not ok with its number, 1`)
    const all = await readItems(host, address, reach)
    expect(all.refused.length === 0, `the conversation’s read served ${all.refused.length} items that do not check`)
    expect(JSON.stringify(all.rows.map((r) => [r.number, hex.encode(r.item.bytes)])) === JSON.stringify([[1, hex.encode(first.bytes)], [2, hex.encode(reply.bytes)]]), 'the conversation’s read did not serve its items, numbered, in the order taken')
    expect(all.rows.every((r) => Math.abs(r.time - Date.now()) < MAX_FUTURE_MS), 'an item’s time is not when the host took it')
    const since = await readItems(host, address, { after: 1, ...reach })
    expect(since.rows.length === 1 && since.rows[0]!.number === 2 && since.cursor === 2, 'the read after number 1 did not serve item 2 alone')
    const view = await viewConversation(host, all.rows, conversation, profileAt([host], Date.now(), reach))
    expect(view.start !== null && view.items.length === 2, 'the conversation’s items do not count for a reader: its start and its message')
  })

  await run('refuses an item that does not check, each with its code', async () => {
    needsFolders()
    const good = await messageItem(a.writer, conversation, { text: 'two' }, time())
    const text = (change: { [key: string]: Json }) => blocks(utf8(canonical({ ...(good.fields as unknown as { [key: string]: Json }), ...change })), good.locked)
    await refuses('/v1/items', [
      [blocks(utf8(good.text.replace('{', '{ ')), good.locked), 'canonical', 'an item that is not canonical text'],
      [text({ more: 1 }), 'shape', 'an item with a field the standard does not name'],
      [text({ address: 'x' }), 'shape', 'an item at no address'],
      [blocks(utf8(good.text), new Uint8Array()), 'shape', 'an item with no locked bytes'],
      [text({ v: 2 }), 'version', 'an item of v 2'],
      [text({ files: [{ sha256: '0'.repeat(64), type, size: 1 }] }), 'files', 'an item naming a file that is not locked'],
    ])
  })

  await run('takes a locked file an item names, and serves it to a member, who opens it', async () => {
    needsFolders()
    await startConversation()
    const plain = crypto.getRandomValues(new Uint8Array(64))
    const locked = await lockFile(plain, type)
    const item = await messageItem(a.writer, conversation, { text: 'a file' }, time(), { files: [locked.file] })
    const { number } = await take('/v1/items', item.bytes, 'an item naming a locked file')
    const answer = await put(locked.file.sha256, LOCKED_FILE_TYPE, locked.bytes)
    expect(answer === 'ok', `the locked file an item names: answered ${answer}, not ok`)
    // b's app: the item, opened with the conversation's key, then the file from the conversation's host.
    const row = (await readItems(host, await addressOf(conversation), { after: number! - 1, ...reach })).rows[0]
    expect(row !== undefined && row.number === number, 'the conversation’s read did not serve the item')
    const opened = await openItem(row.item, conversation)
    const file = opened.kind === 'message' ? opened.fields.files?.[0] : undefined
    expect(file !== undefined && file.sha256 === locked.file.sha256, 'the item did not carry the locked file')
    const got = await fetchFile([host], file.sha256, reach)
    expect(got !== null && got.type === LOCKED_FILE_TYPE, `the host did not serve the locked file with its hash, as ${LOCKED_FILE_TYPE}`)
    expect(hex.encode(await openFile(file, got.bytes)) === hex.encode(plain) && file.type === type, 'the locked file did not open to the bytes locked, of the type the item gives')
  })

  /** The knock a left at b's folder, for the shared conversation. */
  let left: Knock | undefined

  await run('takes a knock for a folder whose profile entry here names it and lists a knock key, at that count, keeps the first, and refuses each other with its code', async () => {
    needsFolders()
    await startConversation()
    const was = b.profile!
    const count = knockCount(b)
    // Knocks for the profile entry the host holds, then for the same folder with no knock key.
    await profile(b, { ...b.body, knock: { count } }, 'a profile entry with a knock key’s count only')
    await refuses('/v1/knocks', [[(await knock(conversation, host, was)).bytes, 'closed', 'a knock for a folder whose profile entry lists no knock key']])
    await profile(b, { ...b.body, knock: (await listKnock(b.main.secret, count + 1)) as unknown as Json }, 'a profile entry moving to the next knock key')
    const old = await knock(conversation, host, was)
    const good = await knock(conversation, host, b.profile!)
    const text = (change: { [key: string]: Json }) => blocks(utf8(canonical({ ...(good.fields as unknown as { [key: string]: Json }), ...change })), good.locked)
    const unheld = profileEntry(nobody, { hosts: [host], knock: (await listKnock(nobody.secret, 1)) as unknown as Json }, time())
    await refuses('/v1/knocks', [
      [blocks(utf8(good.text.replace('{', '{ ')), good.locked), 'canonical', 'a knock that is not canonical text'],
      [text({ more: 1 }), 'shape', 'a knock with a field the standard does not name'],
      [text({ knock: 'x' }), 'shape', 'a knock with no knock id'],
      [text({ v: 2 }), 'version', 'a knock of v 2'],
      [(await knock(conversation, host, unheld)).bytes, 'elsewhere', 'a knock for a folder it does not hold'],
      [old.bytes, 'count', 'a knock locked to an older knock key'],
    ])
    await leave(good, 'a knock')
    left = good
    const again = await send('/v1/knocks', (await knock(conversation, host, b.profile!)).bytes)
    expect(again.ok, `another knock with the same id: answered ${again.error}, not ok, as already here`)
    const page = await listKnocks(host, b.writer, time(), reach)
    const held = page.rows.find((r) => r.kind === 'knock' && r.knock.fields.knock === good.fields.knock)
    expect(held?.kind === 'knock' && hex.encode(held.knock.bytes) === hex.encode(good.bytes), 'the list did not serve the first knock with its id, whole')
    const opened = await openKnock(held, await knockKeys(b), { profileOf: profileAt([host], Date.now(), reach), ...reach })
    expect(hex.encode(opened.conversationKey) === hex.encode(conversation), 'b’s key did not open the knock to a’s conversation')
  })

  await run('lists a folder’s knocks to a key with read-conversations, by a signed request, after a cursor, and refuses each other request with its code', async () => {
    needsFolders()
    if (!left) throw new Unchecked('no knock was left to list: the check that leaves one stopped first')
    const at = time()
    const all = await listKnocks(host, b.writer, at, reach)
    expect(all.refused.length === 0, `the list served ${all.refused.length} knocks that do not check, or are another folder’s`)
    expect(all.rows.some((r) => r.kind === 'knock' && r.knock.fields.knock === left!.fields.knock), 'the list did not serve the knock left')
    const empty = await listKnocks(host, b.writer, at, { after: all.cursor, ...reach })
    expect(empty.rows.length === 0 && empty.cursor === all.cursor, 'a list after the cursor was not empty, at the cursor asked with')
    const signed = (value: { [key: string]: Json }, key = b.writer.key) => signText(value, (bytes) => sign(key, bytes)).bytes
    const fields = { v: 1, folder: b.id, key: b.writer.id, time: time(), request: 'list', after: 0 }
    const { after: _, ...noCursor } = fields
    const writes = await newKeyFor(b, ['write-conversations'])
    await profile(b, { ...b.body, keys: [...(b.body.keys as Json[]), writes.listed] }, 'a profile entry listing a key without read-conversations')
    await refusesRequests('/v1/knocks/list', [
      [signed({ ...fields, more: 1 }), 'shape', 'a list request with a field the standard does not name'],
      [signed({ ...fields, after: -1 }), 'shape', 'a list request with no cursor'],
      [signed({ ...noCursor, request: 'remove', knock: left!.fields.knock }), 'shape', 'a remove request sent to list'],
      [signed({ ...fields, v: 2, more: 1 }), 'version', 'a list request of v 2, with a field this version does not know'],
      [signed({ ...fields, time: Date.now() - REQUEST_WINDOW_MS - MINUTE }), 'time', 'a list request eleven minutes old'],
      [signed({ ...fields, folder: folderIdOf(nobody.publicKey) }), 'elsewhere', 'a list request for a folder it does not hold'],
      [signed({ ...fields, key: newAccessKeyId() }), 'unlisted', 'a list request by a key the profile entry does not list'],
      [listRequest(writes.writer, time(), 0).bytes, 'unlisted', 'a list request by a key listed without read-conversations'],
      [signed(fields, stranger), 'signature', 'a list request another key signed'],
    ])
  })

  await run('raises a flag on a knock it holds, refuses one on no knock, and lists a flagged knock again as its id and flag time', async () => {
    needsFolders()
    if (!left) throw new Unchecked('no knock was left to flag: the check that leaves one stopped first')
    const at = time()
    const { cursor } = await listKnocks(host, b.writer, at, reach)
    const raised = await flag(b.id, left.fields.knock)
    expect(raised.ok, `a flag on a knock it holds: answered ${raised.error}`)
    const none = await flag(b.id, base58.encode(crypto.getRandomValues(new Uint8Array(32))))
    expect(!none.ok && none.error === 'unknown', `a flag on no knock it holds: answered ${none.ok ? 'ok' : none.error}, not unknown`)
    const shape = await send('/v1/flags', utf8(JSON.stringify([{ to: 'x', knock: left.fields.knock }])), { type: 'application/json', pay: false })
    expect(!shape.ok && shape.error === 'shape', `a flag for no folder id: answered ${shape.ok ? 'ok' : shape.error}, not shape`)
    const since = await listKnocks(host, b.writer, at, { after: cursor, ...reach })
    const row = since.rows.find((r) => r.kind === 'flag' && r.id === left!.fields.knock)
    expect(row?.kind === 'flag' && Math.abs(row.flag - Date.now()) < MAX_FUTURE_MS, 'the list after the cursor did not serve the flagged knock as its id and flag time')
    expect(!since.rows.some((r) => r.kind === 'knock' && r.knock.fields.knock === left!.fields.knock), 'the list after the cursor served the flagged knock whole again')
    const whole = (await listKnocks(host, b.writer, at, reach)).rows.filter((r) => (r.kind === 'knock' ? r.knock.fields.knock : r.id) === left!.fields.knock)
    expect(whole.length === 1 && whole[0]!.kind === 'knock' && whole[0]!.flag === row.flag, 'the list from the start did not serve the knock whole, once, with its latest flag time')
  })

  await run('removes a knock by a signed request, and closes its id: a knock or a flag with it again is refused', async () => {
    needsFolders()
    if (!left) throw new Unchecked('no knock was left to remove: the check that leaves one stopped first')
    const id = left.fields.knock
    await refusesRequests('/v1/knocks/remove', [[listRequest(b.writer, time(), 0).bytes, 'shape', 'a list request sent to remove']])
    const res = await hostFetch(`${host}/v1/knocks/remove`, { method: 'POST', headers: { 'content-type': ENTRIES_TYPE }, body: new Uint8Array(removeRequest(b.writer, id, time()).bytes) })
    const answer = (await res.json().catch(() => ({}))) as { ok?: boolean; error?: string }
    expect(res.status === 200 && answer.ok === true, `a remove request: answered ${res.status} ${answer.error ?? ''}`)
    const listed = await listKnocks(host, b.writer, time(), reach)
    expect(!listed.rows.some((r) => (r.kind === 'knock' ? r.knock.fields.knock : r.id) === id), 'the list still served the knock removed')
    await refuses('/v1/knocks', [[(await knock(conversation, host, b.profile!)).bytes, 'closed', 'a knock whose id was removed']])
    const closed = await flag(b.id, id)
    expect(!closed.ok && closed.error === 'closed', `a flag on a removed knock: answered ${closed.ok ? 'ok' : closed.error}, not closed`)
  })

  await run('drops a folder’s knocks when its profile entry no longer names the host, or is a delete, and none on a later start', async () => {
    needsFolders()
    // Another conversation: the shared one's knock id is closed at b.
    const other = newKey()
    const gone = await knock(other, host, b.profile!)
    await leave(gone, 'a knock')
    await profile(b, { ...b.body, hosts: ['https://elsewhere.example'] }, 'a profile entry that no longer names the host')
    await refusesRequests('/v1/knocks/list', [[listRequest(b.writer, time(), 0).bytes, 'elsewhere', 'a list request for a folder whose profile entry no longer names the host']])
    await profile(b, { ...b.body, hosts: [host] }, 'a profile entry that names the host again, joining it')
    const back = await listKnocks(host, b.writer, time(), reach)
    expect(!back.rows.some((r) => r.kind === 'knock' && r.knock.fields.knock === gone.fields.knock), 'the list served a knock taken before the folder left')
    // Dropped, not closed: the same id is taken again.
    const before = await knock(other, host, b.profile!)
    await leave(before, 'a knock dropped when the folder left, again')
    await start(b)
    const after = await listKnocks(host, b.writer, time(), reach)
    expect(!after.rows.some((r) => r.kind === 'knock' && r.knock.fields.knock === before.fields.knock), 'the list served a knock taken before the folder was deleted')
    const again = await knock(other, host, b.profile!)
    await leave(again, 'a knock dropped by a delete, again')
    await profile(b, { ...b.body, start: time() }, 'a profile entry that starts the folder again')
    const kept = await listKnocks(host, b.writer, time(), reach)
    expect(kept.rows.some((r) => r.kind === 'knock' && r.knock.fields.knock === again.fields.knock), 'a later start dropped a knock')
  })
}
