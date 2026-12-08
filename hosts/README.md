# hosts

Part of [Forest's standard](../README.md).

## What it is

How a profile's folder is written, kept on hosts and read: its entries, public or locked; its
profile entry, which lists its access keys and what each may do; its files; its conversations with
other profiles, and the knocks that tell it one is there; and the host API every host answers. A
folder lives at its main key: its folder id is that key's fingerprint. An entry is a small signed
value at a path; a conversation is items added at one host, locked with a key its members share.
Hosts serve folders to anyone, and every reader checks every signature itself, so a host can
withhold an entry or an item but never forge one. This README is the standard: `src/` does every
MUST in it (MUST, SHOULD and MAY as in RFC 2119), and `test/` checks it. A code in brackets is the
error a refusal gives (`CODES`, in `src/codes.ts`, for apps to import).

## How it works

| What | Who enforces it | How |
|---|---|---|
| Writing | hosts and readers | an entry counts only when an access key the folder's profile entry lists with `write` signed it, and the profile entry only when the main key did; a host takes, and a reader counts, nothing else |
| Reading | folder keys | a locked entry opens only with the folder key it was locked with, which each key with `read` is handed in its note (Access keys) |
| Updating the profile entry | hosts | a host takes a profile entry only where it goes forward from the one it holds (Updates), so two made on two devices always merge into one every host takes |
| Talking | conversation keys and readers | an item opens only with its conversation's key, which knocks hand to its members, and counts only when a member's key with `write-conversations` signed it |
| Knocking | hosts | a host takes a knock for a folder only for the knock key its profile entry lists now, and lists the folder's knocks only to its keys with `read-conversations` |

### Folders

A folder is every entry signed for one main key, one current entry per path. Its id, the **folder
id**, is the main key's fingerprint ([keys](../keys/README.md#the-main-key)) in base58: no sign-up,
no registry. Anyone who knows it reads the folder, at the hosts its profile entry names.

| Path | What it holds | Written by |
|---|---|---|
| `profile` | the profile entry: hosts, label and profile id, keys (The profile entry) | the main key |
| `proof/…` | proofs: `proof/main-key` and `proof/verification/<key>` (Proofs) | an access key with `write` |
| any other | anything the writer chooses: a market's listings and reviews, an app's own entries | an access key with `write` |

- A path is 1 to 4 segments separated by `/`, each `[a-z0-9][a-z0-9._-]{0,63}`, at most 256 bytes.
  `profile` is a single path: `profile/<anything>` is refused.
- Apart from `profile` and `proof/`, paths and bodies are the writer's. The main way is the paths
  and bodies of the market the label names, which
  [markets](https://github.com/foundationforest/markets) keeps. Readers MAY ignore a first segment
  they do not know.
- An entry sits in the folder of the profile that wrote it, so the profile a review is about cannot
  erase it; the one who wrote it can.
- A folder that takes part in no market needs no profile id: it is a main key and its access keys.
  Anyone can keep one; an app's Profiles folder ([keys](../keys/README.md#the-recipe)) is one, all
  locked. Most folders sit under a market's label.

### Entries

An entry is three blocks, each its length in 4 bytes, big-endian, then its bytes:

| Block | What it holds |
|---|---|
| the text | the entry's canonical text, UTF-8 |
| the locked bytes | empty, unless the entry is locked (Locked entries) |
| the signature | the access key's full signature, or the main key's signature on the profile entry |

```
{ "v": 1, "folder": <folder id>, "path": <path>, "time": <ms since 1970>,
  "key": <access key id> | "main": <the main key's public key>,
  "body"?: <object>, "locked"?: <folder key count>, "files"?: [ … ] }
```

- **What is signed** is the first two blocks with their lengths: the text and the locked bytes. The
  **id** is lowercase hex of the SHA-256 of what is signed, so the same entry has one id however its
  signature is spelled. The locked bytes and the signature travel as raw bytes beside the text, so
  the text stays readable as it is.
- **`v`** is 1, and no field but those above is allowed. `time` is whole milliseconds, 0 to
  2^53 − 1, the writer's. **An entry with no `body`**, and not locked, is a delete: it deletes its
  path.
- **`key`** is the id of the access key that signed, with a full signature
  ([keys](../keys/README.md#access-keys)): every entry's but the profile entry's. **`main`** is the
  main key's 64-byte public key in base64url, the profile entry's only, deletes included: its
  fingerprint MUST be the folder id [`key`], and the main key signs the profile entry and no other.
- **Canonical text.** RFC 8785 (JCS) over a narrowed JSON. Strings have no lone surrogates;
  numbers are whole, within ±(2^53 − 1), so money and coordinates are decimal text (`"30"`,
  `"38.72"`); arrays have no holes; object keys match `^[a-z][a-zA-Z0-9]{0,63}$`; nesting is at most
  16 deep. A reader MUST re-serialize what it parsed and refuse the entry unless the result equals
  the bytes it received. Raw values in the text are base64url without padding, in their one
  spelling.
- **An entry says what it is by its own fields,** `folder` and `path`, so its signature is never
  something else's: replayed into another folder or path, it fails.

### Which entry counts

A reader's view of a folder is a pure function of the entries it holds and its clock `now`
(`viewFolder`). A is newer than B if `A.time > B.time`, or the times are equal and `A.id > B.id`.

1. Entries dated after `now + 600,000` are held back.
2. The current profile entry is the newest at `profile` signed by the main key whose fingerprint is
   the folder id.
3. Any other entry counts when an access key the current profile entry lists with `write` signed
   it and, if the key ended, it is dated at or before the key's `end`.
4. At each path, the newest entry that counts is current.
5. A delete stays current at its path.
6. A delete at `profile` deletes the folder: nothing else counts.
7. Nothing dated before the current profile entry's `start` counts.

Beyond step 1, readers check no clock. An app dates an edit later than what it replaces, so a slow
clock never makes it lose.

### The profile entry

The entry at `profile`, written by the main key only and never locked [`shape`], describes the
folder; it is the one body every host reads.

```
{ "hosts": [<origin>, …], "label"?: <text>, "profileId"?: <profile id>,
  "knock"?: { "count": <n>, "key"?: <public encryption key> }, "folderKey"?: <n>,
  "start"?: <ms since 1970>,
  "keys"?: [ { "id", "signing", "small", "encryption"?, "note"?, "rights": [ … ],
               "end"?: <ms since 1970> }, … ] }
```

- **`hosts`** is 1 to 8 distinct origins, `https://host[:port]`, lower case, no path (`http` only
  on loopback, for tests). Each holds the whole folder, and an app writes every entry to every one,
  the profile entry first. Moving is copying the folder to the new host: its profile entry, naming
  the new host, then every entry. To leave a host, write a profile entry that no longer names it to
  every host, that one included.
- **`label`** and **`profileId`** are for markets: the label as keys/'s recipe took it, and the
  profile id it gives ([keys](../keys/README.md#the-recipe)). The main key proof shows whether the
  folder is that profile (Proofs).
- **`knock`** is the folder's knock key ([keys](../keys/README.md#knock-keys-and-folder-keys)): its
  count, and its public encryption key while the folder takes knocks. Its secret, the knock secret,
  opens knocks. **`folderKey`** is the count of the current folder key, the one new entries are
  locked with.
- **`start`** is when the folder started again, at or before the profile entry's own `time`:
  nothing dated before it counts.
- **`keys`** lists the access keys (Access keys).
- A market adds its own fields beside these. No rule treats any label specially.

A host checks every field above and refuses a profile entry where one is not as above
[`profile`]; the rest is a reader's, and a market's.

### Access keys

An access key is made from the main key's secret and a random id
([keys](../keys/README.md#access-keys)), so that a device, an AI app, a service or another person
can act for the folder. The profile entry lists each one: its id, its three public keys in
base64url (`signing`, `small`, `encryption`), its rights, its note, and `end`, once it ended.

| Right | The key |
|---|---|
| `read` | is handed the folder keys in its note, so it opens the folder's locked entries |
| `write` | writes any entry in the folder but `profile`: an entry it signs, naming its id in `key`, counts |
| `read-conversations` | is handed the knock secrets in its note, and lists and removes the folder's knocks (Knocks and flags) |
| `write-conversations` | writes in the folder's conversations: an item or a knock it signs counts as the folder's (Conversations) |

- A right the reading code does not know grants nothing, and a listed key with a field it does not
  know counts for nothing: the field could be a limit, and refusing the whole profile entry would
  stop the person updating it on an older host. A key is listed once.
- **No access key writes `profile`**, so none can list itself, add a host or raise its rights: an
  entry at `profile` that names a `key` is refused [`unlisted`].
- **A note** is what the key is handed: the folder keys and knock secrets it holds, each with its
  count, locked to that key's encryption key alone ([keys](../keys/README.md#locking)). It sits in
  the profile entry, so the main key signs it with the rest. Inside, canonical text:
  `{ "folderKeys"?: [{ "count", "key" }], "knockKeys"?: [{ "count", "secret" }] }`. Anyone can hand
  out what they choose; the main way is `giveNotes`: a key with `read` holds every folder key up to
  the current count, so it opens old locked entries too, one with `read-conversations` every knock
  secret, and a key with neither has no note.
- **Ending a key.** The person writes a profile entry that lists it with `end`, at or before that
  entry's `time`. An ended key keeps its `signing` and `small` keys, so what it wrote still checks;
  its `encryption` key and note may go. A host takes nothing more it signs, whatever date it
  carries; what it dated at or before `end` still counts.
- **Moving on.** Ending a key that held the current folder key, or knock secret, moves the folder
  to the next count, and every key not ended gets a new note (`endKey`); a merge that ends
  such a key does the same (`mergeProfiles`). Old locked entries are not locked again.

### Updates

A host that holds a profile entry takes the next one only where it goes forward [`backward`]
(`checkUpdate`):

- every key the held entry lists is still listed, with the same `signing` and `small` keys and
  every right it had;
- a key the held entry ended stays ended, at the same time or earlier;
- `start`, `folderKey` and the knock key's count are each the same or higher;
- a delete may follow anything; after a delete, a profile entry is taken only if its `start` is
  later than the delete's `time`.

So rights are only added, and keys never leave the list: to take a right away, end the key and list
a new one. This is why merges are always taken. Two profile entries made apart, on two devices,
merge into one that goes forward from both (`mergeProfiles`: every key either lists, with
every right either gives it and the earlier end; the later start; the higher counts; the rest from
the newer), and a host that missed an update takes the next. A host takes the first profile entry
of a folder as it comes. No host checks an `end` against its own clock.

### Locked entries

Only the folder's own keys open a locked entry's body. Its text has `locked`, the count of the
folder key it is locked with, in place of `body`; its locked bytes are `lockWith(folder key,
canonical text of { body, files? })` ([keys](../keys/README.md#locking)); and its full signature
covers the text and the locked bytes, outside the lock (`lockedEntry`, `openEntry`).

- A host checks it like any other entry and cannot open it. Anyone sees that it exists, its path,
  its time and its size.
- A reader opens it with the folder key of its count, from its note, and refuses what does not
  open or holds anything but a canonical `{ body, files? }` naming the files its text names
  [`locked`].

### Files

Any entry but a delete MAY name files, beside its body in its text:

```
"files": [ { "sha256": <hex>, "type": <media type>, "size": <bytes> }, … ]
```

- **A file's name** is what a stranger needs to fetch and check it: `sha256` of the bytes, in
  lowercase hex; `type`, `type/subtype` in lower case, at most 255 characters; and `size`, in bytes.
  Each has exactly these three fields, and the list is never empty; anything else is refused
  [`files`] (`fileOf`). They sit beside the body, not in it, so the body is wholly the writer's,
  and a host reads one place whether the entry is locked or not.
- **Upload.** The app writes the entry first, then uploads the bytes to each of the folder's hosts
  (`PUT /v1/files/<sha256>`, `upload`). A host takes them only while a current entry it holds names
  them, with that type and size, so a file needs no signed request of its own. It serves them only
  while one does.
- **Fetch.** Anyone fetches a file from the folder's hosts (`GET /v1/files/<sha256>`, `fetchFile`),
  with nothing to sign. A host MAY answer with a redirect to the bytes, such as a short-lived link
  into a bucket. `fetchFile` follows three redirects at most, each to https (http only on loopback)
  and each through the caller's own `fetch`, so whatever that `fetch` checks, such as refusing
  private addresses, it checks on every hop. In a browser, which hides where a redirect leads, the
  browser follows it. The reader checks the bytes' SHA-256 wherever they came from, and skips a host
  that serves other bytes.
- **A locked entry names locked files only.** Each is the file's bytes locked with a key made for it
  alone (`lockFile`: `newKey`, then `lockWith`), named outside by the locked bytes' hash and size
  and the type `application/octet-stream`, so nothing outside says what it is. Inside, what the
  entry locks names the same files, in the same order, each with its real type and its key in
  base64url (`openFile`). The key is the file's own, so a new version of the entry names the same
  file without uploading it again.

### Proofs

Proofs are entries at paths whose first segment is `proof`, written like any other. The standard
defines two: the verification proof at `proof/verification/<key>`, one entry per verifier key
([verifiers](../verifiers/README.md#the-verification-proof)), and the main key proof at
`proof/main-key`:

```
{ "proof": <256 bytes in base64url>, "proofNumber": <decimal text> }
```

- A reader takes the folder's profile id and proof number (`profileOf`) only when the current
  profile entry states `profileId` and `label`, the entry at `proof/main-key` is current and no
  delete, and keys/'s `checkMainKeyProof` passes for that profile id, its proof number, the hash of
  `forest/profile/<label>`, and the folder id as the main key's fingerprint. So a proof copied to
  another folder fails there.
- A changed profile id or label gains nothing: the main key is fixed, the main key proof must match
  what the profile entry states, and an index is expected to hold an id to the first folder that
  proved it.
- A host checks no proof. A reader ignores a path under `proof/` it does not know.

### Conversations

A conversation is items added at one host, readable only with its key, which its members share.

- **The conversation key** is 32 random bytes (keys' `newKey`), made by whoever starts it, and is
  its one secret: whoever holds it finds, reads and writes the conversation.
- **The address**, where the host keeps it, is HKDF of the key with `address`, 32 bytes, in base58
  (`addressOf`). It opens nothing.
- **The host** is one, the starter's choice, named in the start (the first item) and in every knock,
  since one order needs one host to number it. It numbers the items it takes 1, 2, 3 and so on,
  with no gaps, and keeps its own time with each, unsigned: that order is the conversation's. Items
  are only added.

An item on the wire is two blocks, each its length in 4 bytes, big-endian, then its bytes:

| Block | What it holds |
|---|---|
| the outside text | `{ "v": 1, "address": <address>, "files"?: [ … ] }`, canonical as an entry's: all a host reads |
| the locked bytes | `lockWith(conversation key, signed text)` ([keys](../keys/README.md#locking)) |

- **Signed text** is framed as an entry with no locked bytes: the canonical text, an empty block,
  and the signature, which covers the first two with their lengths. The list and remove requests
  (Knocks and flags) are signed text too. No two kinds share a set of fields, and none has an
  entry's `path`, so a signature never passes for something else.
- **The start** is the first item: `{ v, address, host, folder, key, time, members, continues? }`,
  with a full signature. `host` is the conversation's host; `folder` and `key` name the starter's
  folder and access key, and `time` is the writer's, as in all signed text here. `members` are
  folder ids, each once, the starter's included; they never change. `continues`,
  `{ host, conversationKey }`, names an earlier conversation, and so hands it to every member
  listed.
- **A message** is `{ v, address, folder, key, time, body, files? }`: any body, the main way
  `{ "text": … }`, with a small signature ([keys](../keys/README.md#signatures)), since only those
  who hold the key write anything that opens; or with a full one, when it is meant to be shown
  outside the conversation. The signature's length says which.
- **Files** a message carries are locked files (Files), uploaded to the conversation's host:
  outside, the item names each by the locked bytes' hash and size and the type
  `application/octet-stream`; inside, the message names the same files in the same order, with
  their real types and keys. The host keeps them as long as the conversation.
- Every signed text names the address, so an item moved to another conversation does not open
  there.

**Which items count** (`viewConversation`), for a reader with the key and the items it read at a
host, in the host's order:

1. An item that does not open with the key, or holds anything but a start or a message naming this
   address and the files its outside names, counts for nothing [`locked`].
2. The start is the first item that opens and is a start. It counts when it names the host the items
   were read at and its starter's key passes step 3, with a full signature. If it does not count,
   nothing does, so a copy of the conversation at another host counts for nothing. Nothing before
   the start counts, nor a second start: the members are known only from it.
3. An item after it counts when its `folder` is a member, that folder's profile entry lists `key`
   with `write-conversations`, the host took the item at or before the key's `end`, and the
   signature checks. The host's time, since the writer's could be anything.

The start names members by folder id alone: a reader finds each one's profile entry its own way
(the `profileOf` it gives `viewConversation`), the main way at the hosts it knows the folder at
(`profileAt`), and checks it.

### Knocks and flags

A knock tells a member's folder that a conversation is there; its flag rising tells it there is
news.

- **The knock id** of a member's folder is HKDF of the conversation key with `knock/<folder id>`,
  32 bytes, in base58 (`knockIdOf`): every member works out every other's, and the folder's host
  cannot tell which conversation it is for.
- Every member gets a knock at every host its folder's profile entry names, the starter's folder
  included (`knock`, `knockMembers`).

A knock on the wire is two blocks:

| Block | What it holds |
|---|---|
| the outside text | `{ "v": 1, "to": <folder id>, "knock": <knock id>, "count": <knock key count> }`: all a host reads |
| the locked bytes | `lock([the folder's knock key of that count], the inside)` ([keys](../keys/README.md#locking)) |

- **Inside** is canonical text, `{ v, host, conversationKey }`: the conversation's host and key, and
  no signature. A knock counts only once the start it leads to counts. The start, signed by its
  starter, says who started the conversation, who is in it and at which host, so a signature on the
  knock would prove nothing more, and add about 4.7 KB to each. The outside's `to` and `knock` need
  no copy inside: the knock id is the one the key gives the folder. Anyone who holds the key may
  knock any member.
- **Opening a knock** (`openKnock`) takes the knock secret of its count, from the note of a key with
  `read-conversations` (Access keys). The reader checks that the knock id is the one its
  conversation key gives this folder, so a knock cannot lead to another conversation than its id
  says. The reader then reads
  the conversation at the host the knock names, and the knock counts only when the start counts
  there (Which items count) and lists `to` [`locked`].
- **A flag** is `{ "to": <folder id>, "knock": <knock id> }`, unsigned: knowing the knock id takes
  the conversation's key already, and a signature would show the folder's host who raised it. After
  adding an item, a member raises the flag on every member's knock, at every host each folder names
  (`flagMembers`). Nothing lowers a flag; a host keeps the time it last rose.
- **Listing.** A key the folder's profile entry lists with `read-conversations`, not ended, lists
  the folder's knocks at a host by a request it signs with a full signature,
  `{ v, folder, key, time, request: "list" }`, dated within 600,000 ms of the host's clock, either
  way. The cursor is not signed, so one request serves every poll for ten minutes. The list gives
  the knocks after a cursor: a knock comes whole once, with its latest flag time; when its flag
  rises after that, it comes again as its knock id and flag time only, so a poll pays 89 bytes for
  news of a knock, not 2 KB. A read from the start gives every knock whole once.
- **Removing.** The same key removes a knock by a request it signs,
  `{ v, folder, key, time, request: "remove", knock }`. It closes the knock id at that host for
  good: no knock or flag with it is taken there again. Naming the request in what is signed keeps a
  copied list request from removing anything.
- A delete at `profile` drops the folder's knocks at each host; a later `start` drops none.

### What apps are expected to do

- **Show a message** only when it counts (Which items count) and its member is verified
  ([verifiers](../verifiers/README.md#the-verification-proof)).
- **Keep each member's profile entry checked:** read it again from its hosts, so a key ended since
  is held to its end and a knock goes to the knock key listed now. Keep the copy each message was
  checked against (`viewConversation` gives them, in `profiles`).
- **Knock every member** when starting a conversation, and **raise every member's flag** after
  adding an item.
- **Start a conversation with one other person at a host that person's profile entry names,** so a
  reader rarely meets a host it doesn't use.
- **Ask the person before following a knock to a host they don't use:** the sender chose that host,
  and reading there shows it the reader's network address and when it read (Limits).
- **On a server, follow a knock only to a public `https` origin,** one whose name leads to no
  private, loopback or link-local address, so a knock cannot point the server inside its own
  network.
- **Continue** in a new conversation that points back (`continues`), to take someone out or to move
  host: the members and the host never change. A start that continues hands the earlier
  conversation to every member it lists; to add someone without the history, start without
  `continues`. Once the members continue, each removes the old conversation's knock at its own
  folder, so a member taken out, who still holds the old key, raises no flag there.
- **Start a folder again**, after a delete at `profile`, with its folder key's and knock key's
  counts past the highest it used before the delete: no host holds them after it (Limits).

### Hosts

A host is an origin that answers eleven requests, the host API, however many machines stand behind
it. It has no keys, no sign-up and no login: a signature is all it asks for, and a payment if it
charges. It knows its own origin, from its settings. It reads no body but the profile entry's, and
of the rest only what is outside: each entry's and item's `files`, a knock's folder, id and count.
It needs nothing from an index or another host.

| Request | Body | Answer |
|---|---|---|
| `POST /v1/entries` | entries back to back | NDJSON, one `{i, id?, ok, error?, message?}` a line |
| `POST /v1/folder` | `{ "folder": <folder id>, "paths"?: [<path>, …], "after"?: <cursor> }` | that folder's entries after the cursor, in the order taken |
| `GET /v1/entries?after=` | none | every entry the host holds after the cursor, in the order taken |
| `PUT /v1/files/<sha256>` | the raw bytes, `content-type` their type | `{ok, error?, message?}` |
| `GET /v1/files/<sha256>` | none | the bytes, with the type they came in with, or a redirect to them (Files); or 404 |
| `POST /v1/items` | items back to back | NDJSON, one `{i, number?, ok, error?, message?}` a line |
| `POST /v1/conversation` | `{ "address": <address>, "after"?: <number> }` | that conversation's items after the number, in order |
| `POST /v1/knocks` | knocks back to back | NDJSON, one `{i, ok, error?, message?}` a line |
| `POST /v1/flags` | `[{ "to", "knock" }, …]`, JSON | NDJSON, one `{i, ok, error?, message?}` a line |
| `POST /v1/knocks/list?after=` | a signed list request | the folder's knocks after the cursor |
| `POST /v1/knocks/remove` | a signed remove request | `{ok, error?, message?}` |

- A folder is read by POST, its folder id in the body, since the proxies and platforms in front of
  a host log URLs; so is a conversation, by its address. A host holds only what counts, so that is
  what it serves. A path asked matches itself and every path under it; `readFolder` always asks for
  `profile` too. A read with a field the host does not know, or no folder or address, is answered
  400; so is a write whose blocks do not add up.
- A page's header `forest-cursor` is the last sequence number on it, or, on an empty page, the
  cursor asked with; the next page is after it. A page holds at least one entry, item or knock while
  there is one, however large; an empty page is the end.
- A page gives entries back to back, and each item or knock as **a row**: three blocks, the host's
  own canonical text, then the item's or the knock's two. An item's text says `{ number, time }`,
  and its number is the cursor. A knock's says `{ time, flag? }`, when the host took it and when its
  flag last rose; a knock only flagged after the cursor says `{ knock, flag }`, with two empty
  blocks. For knocks, the cursor is the host's own sequence, and a flag moves the knock to its end.
- A host MAY take only so many entries, items, knocks or flags in a request: one with more gets one
  [`batch`] result, and one with more bytes than it takes, 413. `write`, `addItems`, `leaveKnocks`
  and `raiseFlags` send it again in halves.
- A host MAY answer any request 503, busy, with `Retry-After` in whole seconds, as long as it does
  so before reading the request's body: nothing has been done, the payment included, so sending it
  again is safe. Each call of the package that sends a request waits that long, if 30 seconds or
  less, and sends the same request once more. Asked to wait longer, or answered 503 again, it gives
  back the 503.

**Payment.** A request that writes, `POST /v1/entries`, `PUT /v1/files/<sha256>`, `POST /v1/items`
or `POST /v1/knocks`, MAY carry one header, `forest-payment`. What it holds, what the host charges
for and how it is paid are the host's own. A host that charges MAY refuse what comes without a
payment it takes, by its own choice [`refused`], where the steps below let it. `write`, `upload`,
`addItems`, `leaveKnocks` and `knockMembers` take a `payment`: a function given the host's origin
and the bytes one request carries, called for each request, whose answer, if any, is that
request's header. A flag, a list and a remove carry none.

The package does the steps below that depend on nothing a host chooses. Each runs against the host
as it stands (`Here`): its clock, its origin, and lookups into what it holds that answer at once, so
a host checks and keeps in one synchronous step. Each gives the host's answer where it stops: a
refusal, or `already here`.

- `checkEntryIn`: Taking an entry in, steps 1 to 3 except the size, for an entry the host has
  already read (`readEntry`; `refusal` turns what it throws into an answer). A host that limits
  sizes reads an entry before its size step: step 4 bars it from refusing a profile entry for a
  folder it holds, no larger than the one it holds, and only a read shows whether an entry is one.
- `checkKnockIn` (Taking a knock in, steps 1 to 5 except the size) and `checkKnocksRequest`
  (Listing and removing knocks) take the bytes and give back what they read: no size step for a
  knock or a request depends on what it says.

The host's own code does the rest: its sizes, the refusals it chooses, and dropping what no longer
counts once it keeps something.

**Taking an entry in**, in this order:

1. No larger than the host takes [`size`]; then the checks of Entries, of the profile entry's
   fields and of `files` [`canonical`, `shape`, `version`, `path`, `time`, `key`, `body`,
   `profile`, `files`, `unlisted`], and `time ≤ now + 600,000` [`future`]. An entry the host holds
   already is `already here`.
2. The profile entry: the main key it names signed it [`signature`]; it is newer than the one the
   host holds [`older`], and goes forward from it (Updates) [`backward`].
3. Any other entry: the current profile entry of its folder on this host names this host
   [`elsewhere`], and lists the key with `write` and no `end` [`unlisted`]; that key signed it
   [`signature`]; and it would become current, dated at or after `start` and newer than the entry
   the host holds at its path [`older`].
4. A host MAY refuse an entry by its own choice [`refused`], and the first profile entry of a
   folder it does not hold yet, so joining can cost. It MUST NOT refuse a profile entry for a folder
   it holds, no larger than the one it holds, so a person can always leave or update.

Then it drops what no longer counts, by Which entry counts: the entry the new one replaces; on a
delete at `profile`, every other entry of the folder, keeping the delete; on a later `start`, every
entry dated before it; on an earlier `end`, what that key dated after it; and every file no current
entry or item names.

**Taking a file in**: a declared size larger than the host takes gets 413, unread; then, in order:

1. `content-type` is a media type [`shape`].
2. A current entry, or an item, this host holds names the hash in the path [`unnamed`], with this
   type and size [`shape`].
3. The bytes' SHA-256 is the hash in the path [`hash`].
4. Bytes the host holds already are `already here`.
5. The host's own choice allows them, by their size, their type, or what the folder holds already
   [`refused`].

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

1. Signed text, as Knocks and flags says, naming the request this path takes [`canonical`,
   `shape`, `version`, `key`, `time`].
2. Dated within 600,000 ms of the host's clock, either way [`time`].
3. The host holds the folder's profile entry [`elsewhere`], even one that no longer names this
   host, so someone whose profile entry has moved to another host can still read and clear what's
   left here.
4. It lists the key with `read-conversations`, and no `end` [`unlisted`].
5. That key's full signature checks [`signature`].

A remove drops the knock and closes its id here, held or not, so a member can leave at a host the
knock never reached. After a delete at `profile`, closed ids stay closed.

**What a host chooses**, and says where it describes itself:

- **Sizes:** the largest entry, file, item and knock; how many a request may carry; how many, and
  how many bytes, a page holds. A client sends a refused request again in halves and follows the
  cursor; a reader MAY skip anything it finds too big, more than 1 MiB an entry unless told
  otherwise.
- **Joining:** whether it takes a folder's first profile entry, and at what price.
- **Conversations and knocks:** what it charges for an item or a knock, if anything, and how long it
  keeps a conversation and its files.
- **Types:** which file types it takes. A locked file's is always `application/octet-stream`, so a
  host that refuses that type takes no locked file.
- **The rest:** rate limits (a host at its limit answers busy, 503), logging and storage.

### The host check

Any host can check that it answers the host API: `npm run check-host -- <origin>`, or `checkHost`
from code. It writes from two folders of one seed, labelled `check/a` and `check/b`, with access
keys it makes, sends each of the eleven requests, and checks every answer and every code a host
answers. Each of its fifteen checks comes back ok, failed, or unchecked where a refusal the host
made by its own choice (`refused`, `size`, `batch`, 413, or a 503, which the check does not wait on)
stopped it: only what breaks the host API fails. Without `SEED`, each run's folders are new to the
host; on a host that charges to join, `SEED`, 64 hex characters, gives a seed whose folders it holds
already, and `checkHost` takes the host's `payment` too. A run first deletes each check folder the
host holds and starts it again, with new keys and its knock key's count past the one before, so the
profile entry does not grow from run to run.

### What it costs

Measured by `npm run measure` on Node 22.23, a 4-core Xeon at 2.30 GHz; sizes are on the wire.

| What | Size |
|---|---|
| The smallest entry (a delete) | 4,879 bytes |
| A listing with a short body | 4,930 bytes |
| A locked entry with a short body | 4,957 bytes |
| The main key proof entry | 5,348 bytes |
| The profile entry, one access key | 58,710 bytes |
| The profile entry, two access keys | 67,238 bytes |
| Each more live key, with its note | 8,528 bytes |
| Each more ended key | 3,913 bytes |
| A short message, small signature | 421 bytes |
| The same message, full signature | 5,055 bytes |
| The start, two members | 5,162 bytes |
| A knock | 2,010 bytes |
| A flag, in a request | 108 bytes |
| A list request | 4,884 bytes |
| A short message, as a row of a page | 458 bytes |
| A knock, as a row of a list, whole | 2,036 bytes |
| A flagged knock, as a row after that | 89 bytes |

| Step | Time |
|---|---|
| Signing the profile entry | 243 ms |
| Checking it | 9.4 ms |
| Signing any other entry | 6.7 ms |
| Checking it | 7.7 ms |
| A view of a folder of 100 entries, every signature checked | 699 ms |
| The profile id a folder shows, its proof checked | 32 ms |
| Making a short message: a small signature, then locking | 1.2 ms |
| Opening it and checking its signature | 3.6 ms |
| Making it with a full signature | 9.2 ms |
| Opening it and checking that | 6.9 ms |
| Making a knock: locking to a knock key | 7.1 ms |
| Opening a knock | 11 ms |
| Signing a list request | 9.4 ms |
| A view of a conversation of 100 items, every signature checked | 355 ms |

Public keys and notes are base64url in the text: as bytes beside it they would save 3.6% of a
profile entry with one key and 6.3% with two, since the main key's 49,856-byte signature is most of
it.

## Use it

```ts
import { accessKey, mainKey, newAccessKeyId, newKey, newSeed } from '@foundationforest/keys'
import { addItems, entry, folderIdOf, giveNotes, keysOf, knockMembers, listKey, listKnock, listKnocks, listRequest, lockedEntry, messageItem, openEntry, openKnock, openNote, profileAt, profileEntry, readFolder, startItem, write } from '@foundationforest/hosts'

const host = 'https://host.example'

// A profile's folder lives at its main key. Its profile entry lists a laptop's access key, with
// every right, and a knock key; the laptop's note hands it folder key 1 and knock secret 1.
async function profile(label: string) {
  const main = await mainKey(newSeed(), label)
  const id = newAccessKeyId()
  const laptop = await accessKey(main.secret, id)
  const listed = listKey(laptop, id, ['read', 'write', 'read-conversations', 'write-conversations'])
  const body = await giveNotes(main.secret, { hosts: [host], folderKey: 1, knock: await listKnock(main.secret, 1), keys: [listed] })
  const written = profileEntry(main, body, Date.now())
  await write([host], [written])
  const note = await openNote(laptop, keysOf(written.fields.body).find((k) => k.id === id)!.note!)
  return { as: { folder: folderIdOf(main.publicKey), id, key: laptop }, entry: written, note }
}
const tutor = await profile('tutoring/tutor')
const student = await profile('tutoring/student')

// The tutor's laptop writes a listing (its fields are its market's) and a locked entry. Anyone
// reads the folder and checks every signature; the note opens the locked entry.
const lesson = await lockedEntry(tutor.as, 'notes/lesson', { text: 'chapter 4' }, Date.now(), { count: 1, key: tutor.note.folderKeys.get(1)! })
await write([host], [entry(tutor.as, 'listing/maths', { about: 'calculus, 30 an hour' }, Date.now()), lesson])
const view = await readFolder([host], tutor.as.folder, Date.now())
console.log(view.current.get('listing/maths')!.fields.body, (await openEntry(view.current.get('notes/lesson')!, tutor.note.folderKeys)).body)

// The student starts a conversation at the host, writes in it, and knocks both members.
const key = newKey()
const members = [student.as.folder, tutor.as.folder]
await addItems(host, [await startItem(student.as, key, host, members, Date.now()), await messageItem(student.as, key, { text: 'Thursday at 5?' }, Date.now())])
await knockMembers(key, host, [student.entry, tutor.entry])

// The tutor lists its knocks, opens the new one with its note, and reads the conversation.
for (const row of (await listKnocks(host, listRequest(tutor.as, Date.now()))).rows) {
  if (row.kind !== 'knock') continue // a knock listed before, flagged since
  const { view } = await openKnock(row, tutor.note.knockKeys, { profileOf: profileAt([host], Date.now()) })
  console.log(view.items.map((r) => (r.opened.kind === 'message' ? r.opened.fields.body : 'the start')))
}
```

The import path is `@foundationforest/hosts`, built to `dist/` with types; the keys come from
keys/. `readFolder` reads the hosts given and every host the folder's profile entry names, and lists
any that failed in `failed`; every request goes through the caller's own `fetch` if given, and,
given `redirect: 'error'`, refuses a host that redirects. A host reads a request's entries with
`splitEntries` and its items or knocks with `splitUnits`, and frames a page's rows with `blocks`,
all from the root.

Two more import paths stay out of the root, so an app that imports the package takes neither:

| Import path | What it gives | For |
|---|---|---|
| `@foundationforest/hosts/check` | `checkHost` (The host check) | any host, to check it answers the host API |
| `@foundationforest/hosts/test-host` | `TestHost`, the test host: a host that keeps what it takes in memory, chooses nothing of its own and listens on loopback (`listen()` gives its URL); Node only | any service or app, to test against the standard's own host |

## Run it

```
npm ci && npm run build      # at the root: keys/ and hosts/, among the rest, to dist/
cd hosts
npm run check                # type-check
npm test                     # everything, on loopback
npm run measure              # the numbers in What it costs
npm run check-host -- <origin>   # the host check, against a host
node test/vectors.ts         # print the test vectors
npm run main-key-proof       # make test/main-key-proof.json again
```

Node 22.18 or later. Built from existing pieces, unchanged: `@noble/hashes`, `@scure/base` and
`canonicalize`, with keys/'s keys and locking.

`test/` runs everything against the test host (`src/test-host.ts`), tries to break each promise,
merges profile entries made apart, talks over two hosts, runs the host check against hosts that
break the host API, recomputes the vectors in `test/vectors.json` with a second implementation of
each step, and imports each export by the package's name, as an outside user does, from `dist/`.

## Promises

- **An entry checks the same wherever it comes from.** One spelling of its text, its blocks and
  their lengths, and strict signatures: a host cannot forge or change an entry, only withhold it.
- **Every reader computes the same view from the same entries,** wherever they came from and in
  whatever order. Its clock matters only to hold back entries dated more than ten minutes ahead.
- **Only a folder's main key, and the access keys its profile entry lists with `write`, write its
  entries.** Only the main key writes the profile entry; a host takes any other entry only when such a
  key that has not ended signed it; and a reader counts one an ended key signed only when it is
  dated at or before its `end`.
- **A person can always move.** A folder's id is its main key's fingerprint, not a host's address.
  A host never refuses a profile entry for a folder it holds, no larger than the one it holds, by
  its own choice, though it may refuse a folder's first, so joining a host can cost.
- **A host holds nothing secret of the people it serves, and opens nothing locked.** It has no
  keys, no sign-up and no login, and cannot open a locked entry, a locked file, a note, a
  conversation's item or a knock.

## Limits

- A host can withhold any entry, or the whole folder; a reader reads every host the folder names.
- A key with `write` can write any path but `profile`, `proof/` included, until it is ended.
- What a key could open, it keeps: ending it locks nothing again, and its old note opens every
  locked entry locked before it ended.
- The owner states when a key ended, and no host checks it: a key can be ended as of an earlier
  time, and what it sent after then stops counting. Whoever kept the profile entry they checked a
  message against holds the owner's signed word that the key was live then, and the gap between an
  end time and its profile entry's own time is public.
- A stolen key's entries dated before its end still count for a reader that also reads a host the
  folder does not name.
- Entry times are the writer's: a host checks them only against its ten-minute allowance.
- Rights are only added: to take one away, end the key and list a new one.
- What an ended key wrote reaches a new host only when a live key writes it again.
- Starting again stops every entry dated before the start from counting, the person's own among
  them.
- After a delete no host holds the counts, so a folder started again at a count it used before is
  open to keys that held it.
- Each ended key stays in the profile entry for good: about 3.9 KB each.
- A host keeps only the newest entry at each path; older history is in the app's copies, or
  nowhere.
- A delete is a request: whoever fetched what was public has it.
- Nobody but the key a note is for checks it: a note missing a folder key shuts that key out of the
  entries locked with it.
- No forward secrecy: a folder key that leaks opens every entry locked with it that a host or a copy
  still holds.
- A locked entry and a locked file show their size and when they came, never what they are.
- A file is only as true as its hash: a host checks the hash and the size, never the type.
- A host sees which folders each reader asks for.
- Checking signatures in JavaScript is slow: about 8 ms an entry, so a busy host or index checks
  them in native code.
- A conversation's host can tell who is in it and when they talk, from timing. It can never read or
  forge an item.
- The order is the host's word: nobody signs its numbers and times.
- Whoever holds a conversation's key reads and writes it, and knocks its members: a member taken
  out, or the holder of an ended key, can until the others continue in a new conversation, and can
  add items and knocks the host may charge for.
- A host keeps the first knock with each id: whoever holds a conversation's key and knocks a member
  first at a host, naming a host that does not hold the conversation, keeps that member from
  finding it through that knock.
- A folder's host sees when a knock arrives and when its flag rises.
- Opening a knock makes the reader contact the host the knock names, which the sender chose: the
  sender can learn the reader's network address and when it read, and a reader on a server can be
  pointed at a private address.
- A small signature can be faked by a member who has a quantum computer, so a message meant to
  stand outside the conversation takes a full one.
- Nobody deletes a conversation through the host API.
- A first knock at a host that charges needs that host's payment.

## FAQ

**Why does a folder live at its main key, not at its profile id?**
A host checks signatures and no proof. The main key's fingerprint is something it checks from the
profile entry alone; that a folder is a profile is the main key proof's, which readers and indexes
check.

**Why are public keys and notes text in the profile entry, not bytes beside it?**
Bytes would save little (What it costs), and every reader would need a map from the text's list to
the bytes. Text keeps one place to read.

**Why do files sit beside the body, not in it?**
A locked entry must name its files outside its lock, so hosts know which bytes to keep. Putting
`files` beside `body` for every entry gives hosts one place to read, and leaves the body wholly the
writer's, with no field the standard reserves inside a market's body.

**Why is the knock key `{ count, key? }`?**
Counts only go up (Updates), so a folder that took knocks cannot drop the field to stop. It moves to
the next count with no `key` instead, and a merge still takes the higher count.

**Why does a host take a folder's first profile entry as it comes, even an old one?**
It has nothing to compare it with. An old one planted at a host the folder never named gains
nothing: a host takes the folder's other entries only while its profile entry there names it.
