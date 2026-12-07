// A conversation end to end, over two loopback hosts, as two apps run it: the tutor's folder at host
// A, the student's at B and A. The tutor starts a conversation at A and knocks every member at every
// host its folder names; the student lists its knocks, opens one with its note, reads the
// conversation and answers; each raises every member's flag after adding; each lists again and sees
// the flag.

import assert from 'node:assert/strict'
import { test } from 'node:test'
import { newKey } from '@foundationforest/keys'
import { addItems, flagMembers, knockMembers, listKnocks, openKnock, profileAt, readItems, write } from '../src/client.ts'
import { addressOf, messageItem, startItem, viewConversation } from '../src/conversations.ts'
import { type Body, profileEntry } from '../src/entry.ts'
import { listRequest } from '../src/knocks.ts'
import { giveNotes, listKey, listKnock, openNote } from '../src/notes.ts'
import { FOLDER, OTHER_FOLDER, PHONE, STUDENT, asPhone, asStudent, main, other, phone, student } from './fixtures.ts'
import { startHost } from './helpers.ts'

const ALL = ['write-conversations', 'read-conversations'] as const

test('a conversation over two hosts: the start, knocks at every host, messages, flags, lists, and a knock opened with a note', async (t) => {
  const [a, b] = [await startHost(), await startHost()]
  t.after(() => Promise.all([a.close(), b.close()]))
  const now = Date.now()
  const tutor = profileEntry(main, await giveNotes(main.secret, { hosts: [a.url], knock: (await listKnock(main.secret, 1)) as Body, keys: [listKey(phone, PHONE, [...ALL])] as unknown as Body[] }), now)
  const pupil = profileEntry(other, await giveNotes(other.secret, { hosts: [b.url, a.url], knock: (await listKnock(other.secret, 1)) as Body, keys: [listKey(student, STUDENT, [...ALL])] as unknown as Body[] }), now)
  await write([a.url], [tutor])
  await write([b.url, a.url], [pupil])
  const profileOf = profileAt([a.url, b.url], now)

  // The tutor starts at A, with both folders, and knocks both, at every host each folder names.
  const K = newKey()
  const added = await addItems(a.url, [await startItem(asPhone, K, a.url, [FOLDER, OTHER_FOLDER], Date.now())])
  assert.deepEqual(added.results.map((r) => [r.ok, r.number]), [[true, 1]])
  const knocked = await knockMembers(K, a.url, [tutor, pupil])
  assert.deepEqual(
    knocked.map((m) => [m.folder, m.outcomes.map((o) => [o.host, o.results[0]!.ok])]),
    [
      [FOLDER, [[a.url, true]]],
      [OTHER_FOLDER, [[b.url, true], [a.url, true]]],
    ],
  )

  // The student lists its knocks at B, and opens the one there with the knock secret its note holds.
  const studentList = listRequest(asStudent, Date.now())
  const atB = await listKnocks(b.url, studentList)
  assert.equal(atB.rows.length, 1)
  const row = atB.rows[0]!
  assert.ok(row.kind === 'knock')
  const note = (pupil.fields.body!.keys as Array<{ note: string }>)[0]!.note
  const opened = await openKnock(row, (await openNote(student, note)).knockKeys, { profileOf })
  assert.equal(opened.fields.host, a.url)
  assert.equal(opened.view.start?.opened.fields.folder, FOLDER, 'who started it is the start’s word')
  assert.deepEqual(opened.conversationKey, K)
  assert.deepEqual(opened.view.members, [FOLDER, OTHER_FOLDER])
  assert.equal(opened.view.items.length, 1)

  // The student answers at the conversation's host, then raises every member's flag.
  const tutorList = listRequest(asPhone, Date.now())
  const before = await listKnocks(a.url, tutorList)
  const answer = await addItems(opened.fields.host, [await messageItem(asStudent, opened.conversationKey, { text: 'Thursday at 5?' }, Date.now())])
  assert.equal(answer.results[0]!.number, 2)
  const flagged = await flagMembers(opened.conversationKey, [tutor, pupil])
  assert.ok(flagged.every((m) => m.outcomes.every((o) => o.results.every((r) => r.ok))))

  // The tutor sees its knock's flag rise at A, as the knock id and flag time only, and reads what is new.
  const since = await listKnocks(a.url, tutorList, { after: before.cursor })
  assert.deepEqual(since.rows.map((r) => r.kind), ['flag'])
  const news = await readItems(a.url, await addressOf(K), { after: 1 })
  assert.deepEqual(news.rows.map((r) => r.number), [2])
  const all = await readItems(a.url, await addressOf(K))
  const view = await viewConversation(a.url, all.rows, K, profileOf)
  assert.deepEqual(view.items.map((r) => [r.number, r.opened.fields.folder]), [[1, FOLDER], [2, OTHER_FOLDER]])
  assert.equal(view.ignored.size, 0)

  // The tutor answers; the student's knock flags at both its hosts.
  await addItems(a.url, [await messageItem(asPhone, K, { text: 'Thursday at 5.' }, Date.now())])
  await flagMembers(K, [tutor, pupil])
  for (const at of [b.url, a.url]) {
    const page = await listKnocks(at, studentList)
    assert.deepEqual(page.rows.map((r) => [r.kind, r.flag !== undefined]), [['knock', true]], 'from the start: the knock whole, once, with its latest flag')
  }
})
