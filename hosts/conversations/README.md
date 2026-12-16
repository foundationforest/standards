# conversations

Part of [Forest's standard](../../README.md), under [hosts](../README.md).

## In short

- **What:** How profiles talk. A conversation is a list of messages kept at one host, locked (encrypted) with a key its members share. A knock is the small note that tells you someone started one with you. A flag says there is news.
- **Why it is a shared rule:** Finding someone is no use if you cannot write to them, whichever app and host each of you uses. And what you write is nobody else's business. So messages travel through the same hosts as folders, in one format, and a host carries them without being able to read them.
- **Makes impossible:** Reading or faking a message without the conversation's key. Listing or removing your knocks without a recent request signed by a key you allowed. ([Promises](#promises))
- **Leaves open:** which messages an app shows you, and what a host charges to carry one.
- **Stops:** The host can tell who talks to whom, and when, from timing. The order of messages is the host's word, and it can hide one. A conversation lives at one host: to move it, its members continue in a new one. ([Limits](#limits))
- **Try it:** build at the root, then `cd hosts/conversations && npm test`.
- **Part of:** [hosts](../README.md). One that follows it: [services/host](https://github.com/foundationforest/services/tree/main/host).

## What it is

How profiles talk: a conversation is items added at one host, locked with a key its members share;
a knock tells a member's folder that a conversation is there; a flag tells it there is news. It is
built on [hosts](../README.md): its folders, profile entries, access keys and host API, to
which it adds six requests. A host can withhold an item but never read or forge one. This README
is the standard: `src/` does all of it (MAY as in RFC 2119), and `test/` checks it. A code in
brackets is the error a refusal gives: hosts' `CODES` and this package's `CONVERSATION_CODES`
(`src/codes.ts`), together `ALL_CODES`, for apps to import.

## How it works

The rights `read-conversations` and `write-conversations`, the knock key in the profile entry, and
the notes that hand out knock secrets are hosts' ([Access keys](../README.md#access-keys)).
A field is spelled one way wherever it appears:

| Field | Spelled |
|---|---|
| `v` | 1 |
| `address`, `knock`, `folder`, `to`, each of `members` | 32 bytes in base58 |
| `conversationKey` | 32 bytes in base64url without padding |
| `key` | an access key's id: 32 characters of lowercase hex |
| `host` | an origin, as a profile entry's `hosts` spells one |
| `time`, `count`, `after` | whole numbers: ms since 1970, a count from 1, a cursor from 0 |
| `body` | an object of the narrowed JSON ([hosts](../README.md#entries)) |

### Conversations

- **The conversation key** is 32 random bytes (keys' `newKey`), made by whoever starts it, and is
  its one secret: whoever holds it finds, reads and writes the conversation.
- **The address**, where the host keeps it, is HKDF-SHA512 of the key, with an empty salt and
  `address` as its info ([keys](../../keys/README.md#the-recipe)), 32 bytes, in base58 (`addressOf`).
  It opens nothing.
- **The host** is one, the starter's choice, named in the start (the first item) and in every knock,
  since one order needs one host to number it. It numbers the items it takes 1, 2, 3 and so on,
  with no gaps, and keeps its own time with each, unsigned: that order is the conversation's. Items
  are only added.

An item on the wire is two blocks, each its length in 4 bytes, big-endian, then its bytes:

| Block | What it holds |
|---|---|
| the outside text | `{ "v": 1, "address": <address>, "files"?: [ … ] }`, canonical as an entry's: all a host reads |
| the locked bytes | `lockWith(conversation key, signed text)` ([keys](../../keys/README.md#locking)) |

- **Signed text** is framed as an entry with no locked bytes: the canonical text, an empty block,
  and the signature, which covers the first two with their lengths. The list and remove requests
  (Knocks and flags) are signed text too. No two kinds share a set of fields, and none has an
  entry's `path`, so a signature never passes for something else. `v` is read first [`version`].
- **The start** is the first item: `{ v, address, host, folder, key, time, members, continues? }`,
  signed by the starter's access key ([keys](../../keys/README.md#signatures)). `host` is the
  conversation's host; `folder` and `key` name the starter's folder and access key, and `time` is
  the writer's, as in all signed text here. `members` are folder ids, each once, the starter's
  included; they never change. `continues`, `{ host, conversationKey }`, names an earlier
  conversation, and so hands it to every member listed.
- **A message** is `{ v, address, folder, key, time, body, files? }`: any body, the main way
  `{ "text": … }`, signed by the writer's access key.
- **Files** a message carries are locked files ([hosts](../README.md#files)), uploaded to the
  conversation's host: outside, the item names each by the locked bytes' hash and size and the type
  `application/octet-stream`; inside, the message names the same files in the same order, with their
  real types and keys. The host keeps them as long as the conversation.
- Every signed text names the address, so an item moved to another conversation does not open
  there.

**Which items count** (`viewConversation`), for a reader with the key and the items it read at a
host, in the host's order:

1. An item that does not open with the key, or holds anything but a start or a message naming this
   address and the files its outside names, counts for nothing [`locked`].
2. The start is the first item that opens and is a start. It counts when it names the host the items
   were read at and its starter's key passes step 3. If it does not count, nothing does, so a copy
   of the conversation at another host counts for nothing. Nothing before the start counts, nor a
   second start: the members are known only from it.
3. An item after it counts when its `folder` is a member, that folder's profile entry lists `key`
   with `write-conversations`, the host took the item at or before the key's `end`, and the
   signature checks, and its signed text, its signature aside, is not one that already counts. The
   host's time, since the writer's could be anything.

The start names members by folder id alone: a reader finds each one's profile entry its own way
(the `profileOf` it gives `viewConversation`), the main way at the hosts it knows the folder at
(`profileAt`), and checks it.

### Knocks and flags

- **The knock id** of a member's folder is the same HKDF of the conversation key with
  `knock/<folder id>`, 32 bytes, in base58 (`knockIdOf`): every member works out every other's, and
  the folder's host cannot tell which conversation it is for.
- Every member gets a knock at every host its folder's profile entry names, the starter's folder
  included (`knock`, `knockMembers`).

A knock on the wire is two blocks:

| Block | What it holds |
|---|---|
| the outside text | `{ "v": 1, "to": <folder id>, "knock": <knock id>, "count": <knock key count> }`: all a host reads |
| the locked bytes | `lock([the folder's knock key of that count], the inside)` ([keys](../../keys/README.md#locking)) |

- **Inside** is canonical text, `{ v, host, conversationKey }`: the conversation's host and key, and
  no signature. The start, signed by its starter, says who started the conversation, who is in it
  and at which host, so a signature on the knock would prove nothing more. The outside's `to` and
  `knock` need no copy inside: the knock id is the one the key gives the folder. Anyone who holds
  the key may knock any member.
- **Opening a knock** takes the knock secret of its count, from the note of a key with
  `read-conversations`. `unlockKnock` opens it and contacts no host, so an app reads a knock's host
  before going there: it gives the conversation's host, key and address, once the knock id is the
  one that key gives this folder, so a knock cannot lead to another conversation than its id says.
  `openKnock` then reads the conversation at that host: the knock counts only when the start counts
  there (Which items count) and lists `to` [`locked`].
- **A flag** is `{ "to": <folder id>, "knock": <knock id> }`, unsigned, since a signature would show
  the folder's host who raised it. So anyone who knows the knock id raises it: a member, from the
  key, and every host the folder names, which sees the id in each knock it holds. After
  adding an item, a member raises the flag on every member's knock, at every host each folder names
  (`flagMembers`). Nothing lowers a flag; a host keeps the time it last rose.
- **Listing.** A key the folder's profile entry lists with `read-conversations`, not ended, lists
  the folder's knocks at a host by a request it signs, `{ v, folder, key, time, request: "list",
  after }`, `after` the cursor, 0 for the start. It is dated within 600,000 ms of the host's clock,
  either way: ten minutes is room for clocks a few minutes apart, and since the window runs both
  ways, a copied request stops working within twenty minutes. The cursor is signed with the rest:
  the request is one signed body, none of it in a URL a proxy logs, and a copied request reads only
  from where it was made for. The list gives each knock after the cursor once (Hosts): whole, or,
  where only its flag is news, as its knock id and flag time, so a poll pays 89 bytes for news of a
  knock, not 1.5 KB.
- **Removing.** The same key removes a knock by a request it signs,
  `{ v, folder, key, time, request: "remove", knock }`. It closes the knock id at that host: no
  knock or flag with it is taken there again. The id of a knock the host held stays closed for good;
  a host MAY keep only the latest closed ids of knocks it never held, and says how many where it
  describes itself ([hosts](../README.md#hosts)). Naming the request in what is signed keeps a
  copied list request from removing anything.
- A host drops a folder's knocks when the folder leaves it, or on a delete at `profile`
  ([hosts](../README.md#the-profile-entry)); a later `start` drops none. What it closed stays
  closed, and when the folder comes back, members knock again.

### What apps are expected to do

- **Show a message** only when it counts (Which items count). A reader that reads only the items
  after its cursor checks them against everything it already counted: it gives `viewConversation`
  the view it had (`before`).
- **Give each of a writer's messages a different time,** so two with the same words both count.
- **Keep each member's profile entry checked:** read it again from its hosts, so a key ended since
  is held to its end and a knock goes to the knock key listed now. Keep the copy each message was
  checked against (`viewConversation` gives them, in `profiles`).
- **Start a conversation with one other person at a host that person's profile entry names,** so a
  reader rarely meets a host it doesn't use.
- **Ask the person before following a knock to a host they don't use,** and on a server follow one
  only to a public `https` origin, whose name leads to no private, loopback or link-local address
  (Limits).
- **Continue** in a new conversation that points back (`continues`), to take someone out or to move
  host; to add someone without the history, start without `continues`. Once the members continue,
  each removes the old conversation's knock at its own folder, so a member taken out, who still
  holds the old key, raises no flag there.

### Hosts

A host answers six requests beside [hosts'](../README.md#hosts) five, with the same rules for
pages, batches, busy answers and payment. It reads of an item only its outside, and of a knock its
folder, id and count.

| Request | Body | Answer |
|---|---|---|
| `POST /v1/items` | items back to back | NDJSON, one `{i, number?, ok, error?, message?, payment?}` a line |
| `POST /v1/conversation` | `{ "address": <address>, "after"?: <number> }` | that conversation's items after the number, in order |
| `POST /v1/knocks` | knocks back to back | NDJSON, one `{i, ok, error?, message?, payment?}` a line |
| `POST /v1/flags` | `[{ "to", "knock" }, …]`, JSON | NDJSON, one `{i, ok, error?, message?}` a line |
| `POST /v1/knocks/list` | a signed list request | the folder's knocks after the cursor it names |
| `POST /v1/knocks/remove` | a signed remove request | `{ok, error?, message?}` |

- A conversation is read by POST, its address in the body, as a folder is. A read with a field the
  host does not know, or no address, is answered 400.
- A page gives each item or knock as **a row**: three blocks, the host's own canonical text, then
  the item's or the knock's two. An item's text says `{ number, time }`, and its number is the
  cursor. A knock's says `{ time, flag? }`, when the host took it and when its flag last rose. For
  knocks, the cursor is the host's own sequence: a knock has one place in it, where it was taken
  until a flag moves it to the end. A list gives each knock whose place is after the cursor: whole
  when the host took it after the cursor, else as `{ knock, flag }` with two empty blocks.
- `addItems`, `leaveKnocks` and `raiseFlags` send a request the host refuses as too large again in
  halves.
- **Payment.** `POST /v1/items` and `POST /v1/knocks` MAY carry `forest-payment`, as an entry's
  write does; `addItems`, `leaveKnocks` and `knockMembers` take a `payment`. A refusal of an item or
  a knock MAY carry the host's own `payment` field, as hosts' does. A flag, a list and a remove carry
  none.
- **Files.** A host takes a file's bytes, by hosts' Taking a file in, when an item it holds names
  them too.

`checkKnockIn` (Taking a knock in, steps 1 to 5 but the size) and `checkKnocksRequest` (Listing and
removing knocks) run against the host as it stands (`KnockHere`), as hosts' `checkEntryIn` does.
They take the bytes and give back what they read, or the host's answer: no size step for a knock or
a request depends on what it says.

**Taking an item in**, in this order:

1. No larger than the host takes [`size`]; two blocks, the outside text canonical and as
   Conversations says, its files locked files, and locked bytes [`canonical`, `shape`, `version`,
   `files`]. An item the host holds already, the same bytes, is `already here`, with its number.
2. A host MAY refuse an item by its own choice [`refused`].

Then it gives the item the next number at its address, and its own time.

**Taking a knock in**, in this order:

1. No larger than the host takes [`size`]; two blocks, the outside text canonical and as Knocks and
   flags says, and locked bytes [`canonical`, `shape`, `version`].
2. The current profile entry of `to` on this host names this host [`elsewhere`].
3. It lists a knock key with a public encryption key, and the knock id was not removed here
   [`closed`].
4. A knock this host holds for that folder with that id already is `already here`: the first is
   kept.
5. `count` is the knock key's count that profile entry lists [`count`].
6. A host MAY refuse a knock by its own choice [`refused`].

**Raising a flag**, for each flag, in this order:

1. It is `{ to, knock }`, a folder id and a knock id [`shape`].
2. The knock id was not removed here [`closed`].
3. This host holds a knock for that folder with that id [`unknown`].

Then the flag is up at the host's time, and the knock moves to the end of the folder's list.

**Listing and removing knocks**, in this order, each refusal answered 400 with
`{ ok: false, error, message }`:

1. Signed text, as Knocks and flags says, naming the request this path takes, a list with its
   cursor [`canonical`, `shape`, `version`, `key`, `time`].
2. Dated within the window Listing gives [`time`].
3. The current profile entry of the folder on this host names this host [`elsewhere`]: a folder
   that left has no knocks here.
4. It lists the key with `read-conversations`, and no `end` [`unlisted`].
5. That key's signature checks [`signature`].

A remove drops the knock and closes its id here, held or not, so a member can leave at a host the
knock never reached.

**What a host chooses** beside hosts' list: the largest item and knock, how many items, knocks or
flags a request may carry, what it charges for an item or a knock, if anything, and how long it
keeps a conversation and its files.

### The host check

`npm run check-host -- <origin>`, or `checkHost` from `@foundationforest/conversations/check`, runs
[hosts' check](../README.md#the-host-check), then eight more with the same folders: items,
a locked file an item names, knocks, flags, and the list and remove requests, sixteen checks over
all eleven requests, each ok, failed or unchecked as in hosts'. `conversationChecks` runs the eight
after hosts' `hostChecks`, with the same `checker`: they write from the folders hosts' first check
starts, so run alone, each comes back unchecked.

### What it costs

Measured by `npm run measure` on Node 22.23, a 4-core Xeon at 2.10 GHz, for a member whose
profile entry lists one key with both conversation rights; sizes are on the wire.

| What | Size |
|---|---|
| A short message | 389 bytes |
| The start, two members | 496 bytes |
| A knock | 1,465 bytes |
| A flag, in a request | 108 bytes |
| A list request | 228 bytes |
| A short message, as a row of a page | 426 bytes |
| A knock, as a row of a list, whole | 1,491 bytes |
| A flagged knock, as a row after that | 89 bytes |

| Step | Time |
|---|---|
| Making a short message: signing, then locking | 1.8 ms |
| Opening it and checking its signature | 2.1 ms |
| Making a knock: locking to a knock key | 3.6 ms |
| Opening a knock | 5.8 ms |
| Signing a list request | 0.56 ms |
| A view of a conversation of 100 items, every signature checked | 133 ms |

## Use it

```ts
import { accessKey, mainKey, newAccessKeyId, newKey, newSeed } from '@foundationforest/keys'
import { folderIdOf, giveNotes, keysOf, listKey, listKnock, openNote, profileEntry, write } from '@foundationforest/hosts'
import { addItems, knockMembers, listKnocks, messageItem, openKnock, profileAt, startItem } from '@foundationforest/conversations'

const host = 'https://host.example'

// A folder that takes knocks: its profile entry lists a knock key and a laptop's key with both
// conversation rights; the laptop's note hands it knock secret 1.
async function profile(label: string) {
  const main = await mainKey(newSeed(), label)
  const id = newAccessKeyId()
  const laptop = await accessKey(main.secret, id)
  const listed = listKey(laptop, id, ['read-conversations', 'write-conversations'])
  const written = profileEntry(main, await giveNotes(main.secret, { hosts: [host], knock: await listKnock(main.secret, 1), keys: [listed] }), Date.now())
  await write([host], [written])
  const note = await openNote(laptop, keysOf(written.fields.body).find((k) => k.id === id)!.note!)
  return { as: { folder: folderIdOf(main.publicKey), id, key: laptop }, entry: written, note }
}
const tutor = await profile('tutoring/tutor')
const student = await profile('tutoring/student')

// The student starts a conversation at the host, writes in it, and knocks both members.
const key = newKey()
const members = [student.as.folder, tutor.as.folder]
await addItems(host, [await startItem(student.as, key, host, members, Date.now()), await messageItem(student.as, key, { text: 'Thursday at 5?' }, Date.now())])
await knockMembers(key, host, [student.entry, tutor.entry])

// The tutor lists its knocks, opens the new one with its note, and reads the conversation.
for (const row of (await listKnocks(host, tutor.as, Date.now())).rows) {
  if (row.kind !== 'knock') continue // a knock listed before, flagged since
  const { view } = await openKnock(row, tutor.note.knockKeys, { profileOf: profileAt([host], Date.now()) })
  console.log(view.items.map((r) => (r.opened.kind === 'message' ? r.opened.fields.body : 'the start')))
}
```

The import path is `@foundationforest/conversations`, built to `dist/` with types, beside
`@foundationforest/hosts` and keys/. Every call takes the caller's own `fetch` if given, as hosts'
do. A host reads a request's items or knocks with hosts' `splitUnits`, and frames a page's rows
with `blocks`.

| Import path | What it gives | For |
|---|---|---|
| `@foundationforest/conversations/check` | `checkHost`, `conversationChecks` (The host check) | any host, to check it answers all eleven requests |
| `@foundationforest/conversations/test-host` | `TestHost`, hosts' test host with these six requests; Node only | any service or app, to test against the standard's own host |

## Run it

```
npm ci && npm run build      # at the root: keys/, hosts/ and hosts/conversations/, among the rest, to dist/
cd hosts/conversations
npm run check                # type-check
npm test                     # everything, on loopback
npm run measure              # the numbers in What it costs
npm run check-host -- <origin>   # the host check, hosts' and these, against a host
node test/vectors.ts         # print the test vectors
```

Node 22.18 or later. Built from existing pieces, unchanged: `@noble/hashes` and `@scure/base`, with
keys/'s keys and locking and hosts/'s entries and client.

`test/` runs everything against the test host (`src/test-host.ts`), tries to break each promise,
talks over two hosts, runs the host check against hosts that break the host API, recomputes the
vectors in `test/vectors.json` with a second implementation of each step, and imports each export
by the package's name, as an outside user does, from `dist/`.

## Promises

- **A host can withhold an item but never read or forge one.** An item opens only with its
  conversation's key, and counts only when a member's key with `write-conversations` signed it.
- **A conversation counts at one host only:** the one its start names. A copy elsewhere counts for
  nothing.
- **Only a key with `read-conversations` lists or removes a folder's knocks,** by a request it
  signs, and a copied request stops working within twenty minutes.
- **A knock leads only to the conversation its id names,** and counts only once that conversation's
  start counts and lists the folder.
- **A host that drops a folder drops its knocks:** when the folder leaves or is deleted.

## Limits

- A conversation's host can tell who is in it and when they talk, from timing.
- The order and what is served are the host's word, since nobody signs an item's number or time: a
  host can move, hide or spoil an item with no copy added. A message that landed before the start
  counts for nothing there, and can be added again later and count at its new place.
- A list or remove request names no host: a host that sees one can send it to the folder's other
  hosts within its window, and there read the folder's knock list, its ids, times and flags, though
  not what the knocks say, or remove the same knock.
- Whoever holds a conversation's key reads and writes it, and knocks its members: a member taken
  out, or the holder of an ended key, can until the others continue in a new conversation, and can
  add items and knocks the host may charge for.
- A host keeps the first knock with each id: whoever holds a conversation's key and knocks a member
  first at a host, under the real id but naming a host that does not hold the conversation, keeps
  that member from finding it through that knock.
- A member who deletes their folder can no longer be checked by a reader that kept no copy of their
  profile entry; if they started the conversation, nothing in it counts for that reader.
- A folder's `start` plays no part in which items count.
- A folder's host sees when a knock arrives and when its flag rises.
- Opening a knock makes the reader contact the host the knock names, which the sender chose: the
  sender can learn the reader's network address and when it read, and a reader on a server can be
  pointed at a private address.
- Access keys sign with Ed25519, which is not post-quantum ([keys](../../keys/README.md#limits)):
  items and requests alike.
- Nobody deletes a conversation through the host API.
- A first knock at a host that charges needs that host's payment.

## FAQ

**Why does a folder that leaves a host lose its knocks there, but not its closed knock ids?**
Knocks are the folder's, and a host drops them with the folder. A closed id is a member's word that
it left a conversation: forgetting it would let a knock from that conversation in again once the
folder comes back.
