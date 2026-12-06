# hosts

Part of [Forest's standard](../README.md).

## What it is

How a profile's folder is written, kept on hosts and read: its entries, public or locked; its
profile entry, which lists its access keys and what each may do; its files; and the host API every
host answers. A folder lives at its main key, and its folder id is that key's fingerprint. An entry
is a small signed value at a path. Hosts serve folders to anyone, and every reader checks every
signature itself, so a host can withhold an entry but never forge one. This README is the
standard: `src/` does every MUST in it (MUST, SHOULD and MAY as in RFC 2119), and `test/` checks it.

## How it works

| What | Who enforces it | How |
|---|---|---|
| Writing | hosts and readers | an entry counts only when an access key the folder's profile entry lists with `write` signed it, and the profile entry only when the main key did; a host takes, and a reader counts, nothing else |
| Reading | folder keys | a locked entry opens only with the folder key it was locked with, which the folder's notes hand to the keys with `read` |
| Updating the profile entry | hosts | a profile entry only goes forward from the one a host holds, so two made apart always merge into one every host takes |

### Folders

A folder is every entry signed for one main key, one current entry per path. Its id, the **folder
id**, is the main key's fingerprint ([keys](../keys/README.md#main-keys)) in base58: no sign-up, no
directory. Anyone who knows it reads the folder, at the hosts its profile entry names.

| Path | What it holds | Written by |
|---|---|---|
| `profile` | the profile entry: hosts, label and profile id, keys (The profile entry) | the main key |
| `proof/…` | proofs; the standard defines `proof/main-key` (Proofs) | an access key with `write` |
| any other | anything the writer chooses: a market's listings and reviews, an app's own entries | an access key with `write` |

- A path is 1 to 4 segments separated by `/`, each `[a-z0-9][a-z0-9._-]{0,63}`, at most 256 bytes.
  `profile` is a single path: `profile/<anything>` is refused.
- Beside `profile` and `proof/`, paths and bodies are the writer's. The main way is the paths and
  bodies of the market the label names, which
  [markets](https://github.com/foundationforest/markets) keeps. Readers MAY ignore a first segment
  they do not know.
- An entry sits in the folder of the profile that wrote it, so the profile a review is about cannot
  erase it; the one who wrote it can.
- A folder that takes part in no market needs no profile id: it is a main key and its access keys.
  Anyone can keep one, for private notes, say, all locked; the main way is a market's label.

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
  signature is spelled. Raw bytes travel beside the text, never in it, and the text stays readable
  as it is. A request and a page are entries back to back.
- **`v`** is 1, and no other field is allowed. `time` is whole milliseconds, 0 to 2^53 − 1, the
  writer's. **An entry with no `body`**, and not locked, deletes its path.
- **`key`** is the id of the access key that signed, with a full signature
  ([keys](../keys/README.md#access-keys)): every entry's but the profile entry's. **`main`** is the
  main key's 64-byte public key in base64url, the profile entry's only, deletes included: its
  fingerprint MUST be the folder id [`key`], and the main key signs it, and nothing else.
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
(`viewFolder`):

1. Entries dated after `now + 600,000` are held back.
2. The current profile entry is the newest at `profile` signed by the main key whose fingerprint is
   the folder id.
3. Any other entry counts when an access key the current profile entry lists with `write` signed
   it and, if the key ended, it is dated at or before the key's `end`.
4. A is newer than B if `A.time > B.time`, or the times are equal and `A.id > B.id`. At each path,
   the newest entry that counts is current.
5. An entry with no body is a delete, and stays current at its path.
6. A delete at `profile` deletes the folder: nothing else counts.
7. Nothing dated before the current profile entry's `start` counts.

Beyond step 1, readers check no clock. An app dates an edit later than what it replaces, so a slow
clock never makes it lose.

### The profile entry

The entry at `profile`, written by the main key only, shows the folder, and is the one body every
host reads.

```
{ "hosts": [<origin>, …], "label"?: <text>, "profileId"?: <profile id>,
  "knock"?: { "count": <n>, "key"?: <public encryption key> }, "folderKey"?: <n>,
  "start"?: <ms since 1970>,
  "keys"?: [ { "id", "signing", "small", "encryption"?, "note"?, "rights": [ … ],
               "end"?: <ms since 1970> }, … ] }
```

- **`hosts`** is 1 to 8 distinct origins, `https://host[:port]`, lower case, no path (`http` only
  on loopback, for tests). Each holds the whole folder, and an app writes every entry to every one,
  the profile entry first. Readers are expected to read a folder at the hosts its current profile
  entry names. Moving is copying the folder to the new host: its profile entry, naming the new
  host, then every entry. To leave a host, write a profile entry that no longer names it to every
  host, that one included.
- **`label`** and **`profileId`** are for markets: the label as keys/'s recipe took it, and the
  profile id it gives ([keys](../keys/README.md#the-recipe)). A host checks no proof: whether the
  folder is that profile is the main key proof's (Proofs).
- **`knock`** is the folder's knock key ([keys](../keys/README.md#knock-keys-and-folder-keys)): its
  count, and its public encryption key while the folder takes knocks. **`folderKey`** is the count
  of the folder key locked entries are locked with now.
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
| `read-conversations` | is handed the knock secrets in its note |
| `write-conversations` | none yet |

- Knock keys and the two conversation rights exist, and nothing here uses them yet.
- A right this code does not know grants nothing, and a listed key with a field it does not know
  counts for nothing: the field could be a limit, and refusing the whole profile entry would stop
  the person updating it on an older host. A key is listed once.
- **No access key writes `profile`**, so none can list itself, add a host or raise its rights: an
  entry at `profile` that names a `key` is refused [`unlisted`].
- **A note** is what the key is handed: the folder keys and knock secrets it holds, each with its
  count, locked to that key's encryption key alone ([keys](../keys/README.md#locking)), so the main
  key signs it with the rest. Inside, canonical text:
  `{ "folderKeys"?: [{ "count", "key" }], "knockKeys"?: [{ "count", "secret" }] }`. Anyone can hand
  out what they choose; the main way is `giveNotes`: a key with `read` holds every folder key up to
  the current count, so it opens old locked entries too, one with `read-conversations` every knock
  secret, and a key with neither has no note.
- **Ending a key.** The person writes a profile entry that lists it with `end`, at or before that
  entry's `time`. An ended key keeps its `signing` and `small` keys, so what it wrote still checks;
  its `encryption` key and note may go. A host takes nothing more it signs, whatever date it
  carries; what it dated at or before `end` still counts.
- **Moving on.** Ending a key that held the current folder key, or knock secret, moves the folder
  to the next count, and every key still listed gets its note again (`endKey`); a merge that ends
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

So rights are only added, and keys are never taken off the list: to take a right away, end the key
and list a new one. This is what makes merges always taken: two profile entries made apart, on two
devices, merge into one that goes forward from both (`mergeProfiles`: every key either lists, with
every right either gives it and the earlier end; the later start; the higher counts; the rest from
the newer), and a host that missed an update takes the next. A host takes the first profile entry
of a folder as it comes. No host checks an `end` against its own clock.

### Locked entries

A locked entry's body only the folder's own keys open. Its text has `locked`, the count of the
folder key it is locked with, in place of `body`; its locked bytes are `lockWith(folder key,
canonical text of { body, files? })` ([keys](../keys/README.md#locking)); and its full signature
covers the text and the locked bytes, outside the lock (`lockedEntry`, `openEntry`).

- A host checks it like any other entry and cannot open it. Anyone sees that it exists, its path,
  its time and its size.
- A reader opens it with the folder key of its count, from its note, and refuses what does not
  open or holds anything but a canonical `{ body, files? }` naming the files its text names
  [`locked`].
- An app locks with the current folder key and moves on to the next when it ends a key that held
  it (Access keys).

### Files

Any entry but a delete MAY name files, beside its body in its text:

```
"files": [ { "sha256": <hex>, "type": <media type>, "size": <bytes> }, … ]
```

- **A file's name** is what a stranger needs to fetch and check it: `sha256` of the bytes, in
  lowercase hex; `type`, `type/subtype` in lower case, at most 255 characters; and `size`, in bytes.
  Each item is exactly these three; any other is refused [`files`] (`fileOf`). They sit beside the
  body, not in it, so the body is wholly the writer's, and a host reads one place whether the entry
  is locked or not.
- **Upload.** The app writes the entry first, then uploads the bytes to each of the folder's hosts
  (`PUT /v1/files/<sha256>`, `upload`). A host takes them only while a current entry it holds names
  them, with that type and size, so a file needs no signed request of its own. It serves them only
  while one does.
- **Fetch.** Anyone fetches a file from the folder's hosts (`GET /v1/files/<sha256>`, `fetchFile`),
  with nothing to sign. A host MAY answer with a redirect to the bytes, such as a short-lived link
  into a bucket: `fetchFile` follows three at most, each to https (http only on loopback) and each
  through the caller's own `fetch`, so whatever that checks, such as refusing private addresses,
  it checks on every hop; in a browser, which hides where a redirect leads, the browser follows it.
  The reader checks the bytes' SHA-256 wherever they came from: a host that serves other bytes is
  skipped.
- **A locked entry names locked files only:** each the file's bytes locked with a key made for it
  alone (`lockFile`: `newKey`, then `lockWith`), named outside by the locked bytes' hash and size
  and the type `application/octet-stream`, so nothing outside says what it is. Inside, what the
  entry locks names the same files, in the same order, each with its real type and its key in
  base64url (`openFile`). The key is the file's own, so a new version of the entry names the same
  file without uploading it again.

### Proofs

Proofs are entries at paths whose first segment is `proof`, written like any other. The standard
defines one, the main key proof at `proof/main-key`:

```
{ "proof": <256 bytes in base64url>, "proofNumber": <decimal text> }
```

- A reader takes the folder's profile id and proof number (`profileOf`) only when the current
  profile entry states `profileId` and `label`, the entry at `proof/main-key` counts and is no
  delete, and keys/'s `checkMainKeyProof` passes for that profile id, its proof number, the hash of
  `forest/profile/<label>`, and the folder id as the main key's fingerprint. So a proof copied to
  another folder fails there.
- A changed profile id or label gains nothing: the main key is fixed, the main key proof must match
  what the profile entry states, and an index holds an id to the first folder that proved it.
- A host checks no proof. A reader ignores a path under `proof/` it does not know.

### Hosts

A host is an origin that answers five requests, the host API, however many machines stand behind
it. It has no keys, no sign-up and no login: a signature is all it asks for, and a payment if it
charges. It knows its own origin, from its settings. It reads no body but the profile entry's, and
each entry's `files`, and needs nothing from an index or another host.

| Request | Body | Answer |
|---|---|---|
| `POST /v1/entries` | entries back to back | NDJSON, one `{i, id?, ok, error?, message?}` a line |
| `POST /v1/folder` | `{ "folder": <folder id>, "paths"?: [<path>, …], "after"?: <cursor> }` | that folder's entries after the cursor, in the order taken |
| `GET /v1/entries?after=` | none | every entry the host holds after the cursor, in the order taken |
| `PUT /v1/files/<sha256>` | the raw bytes, `content-type` their type | `{ok, error?, message?}` |
| `GET /v1/files/<sha256>` | none | the bytes, with the type they came in with, or a redirect to them (Files); or 404 |

- A folder is read by POST, its folder id in the body, since the proxies and platforms in front of
  a host log URLs. A host holds only what counts, so that is what it serves. A path asked matches
  itself and every path under it; `readFolder` always asks for `profile` too. A read with a field
  the host does not know, or no folder, is answered 400; so is a write whose blocks do not add up.
- A page's header `forest-cursor` is the last sequence number on it, or, on an empty page, the
  cursor asked with; the next page is after it. A page holds at least one entry while there is one,
  however large; an empty page is the end.
- A request with more entries than the host takes gets one [`batch`] result; with more bytes, 413.
  `write` sends it again in halves.

**Payment.** A request that writes, `POST /v1/entries` or `PUT /v1/files/<sha256>`, MAY carry one
header, `forest-payment`. What it holds, what the host charges for and how it is paid are the
host's own. A host that charges MAY refuse what comes without a payment it takes, by its own choice
[`refused`], where the steps below let it. `write` and `upload` take a `payment`: a function given
the host's origin and the bytes one request carries, called for each request, whose answer, if
any, is that request's header.

Every code in brackets is in `src/codes.ts` (`CODES`), for apps to import.

**Taking an entry in**, in this order, error code in brackets:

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
entry names. What an ended key wrote reaches a host that did not hold it only when a live key
writes it again.

**Taking a file in**, in this order, after answering 413, unread, to a declared size larger than it
takes:

1. `content-type` is a media type [`shape`].
2. A current entry this host holds names the hash in the path [`unnamed`], with this type and size
   [`shape`].
3. The bytes' SHA-256 is the hash in the path [`hash`].
4. Bytes the host holds already are `already here`.
5. The host's own choice allows them, by their size, their type, or what the folder holds already
   [`refused`].

**What a host chooses**, and says where it describes itself:

- **Sizes:** the largest entry and file; how many entries a request may carry; how many entries
  and bytes a page holds. A client sends a refused request again in halves and follows the cursor;
  a reader MAY skip anything it finds too big, more than 1 MiB an entry unless told otherwise.
- **Joining:** whether it takes a folder's first profile entry, and at what price.
- **Types:** which file types it takes. A locked file's is always `application/octet-stream`, so a
  host that refuses that type takes no locked file.
- **The rest:** rate limits, logging and storage.

### What it costs

Measured by `npm run measure` on Node 22.23, a 4-core Xeon at 2.30 GHz; sizes are on the wire.

| Entry | Size |
|---|---|
| The smallest entry (a delete) | 4,879 bytes |
| A listing with a short body | 4,930 bytes |
| A locked entry with a short body | 4,958 bytes |
| The main key proof entry | 5,346 bytes |
| The profile entry, one access key | 58,710 bytes |
| The profile entry, two access keys | 67,238 bytes |
| Each more live key, with its note | 8,528 bytes |
| Each more ended key | 3,913 bytes |

| Step | Time |
|---|---|
| Signing the profile entry | 334 ms |
| Checking it | 12 ms |
| Signing any other entry | 9 ms |
| Checking it | 7 ms |
| A view of a folder of 100 entries, every signature checked | 679 ms |
| The profile id a folder shows, its proof checked | 37 ms |

Public keys and notes are base64url in the text: as bytes beside it they would save 3.6% of a
profile entry with one key and 6.3% with two, since the main key's 49,856-byte signature is most of
it.

## Use it

```ts
import { accessKey, folderKey, mainKey, newAccessKeyId, newSeed } from '@foundationforest/keys'
import { entry, folderIdOf, giveNotes, keysOf, listKey, lockedEntry, openEntry, openNote, profileEntry, readFolder, write } from '@foundationforest/hosts'

const host = 'https://host.example'
const main = await mainKey(newSeed(), 'tutoring/tutor')
const folder = folderIdOf(main.publicKey) // the folder lives at its main key

// The profile entry lists a laptop's access key, which can read and write;
// its note hands it folder key 1.
const id = newAccessKeyId()
const laptop = await accessKey(main.secret, id)
const body = await giveNotes(main.secret, { hosts: [host], folderKey: 1, keys: [listKey(laptop, id, ['read', 'write'])] })
await write([host], [profileEntry(main, body, Date.now())])

// The laptop writes a listing (its fields are its market's) and a locked entry.
const asLaptop = { folder, id, key: laptop }
const lesson = await lockedEntry(asLaptop, 'notes/lesson', { text: 'chapter 4' }, Date.now(), { count: 1, key: await folderKey(main.secret, 1) })
await write([host], [entry(asLaptop, 'listing/maths', { about: 'calculus, 30 an hour' }, Date.now()), lesson])

// Anyone reads the folder and checks every signature; the laptop's note opens the locked entry.
const view = await readFolder([host], folder, Date.now())
const note = keysOf(view.profile!.fields.body).find((k) => k.id === id)!.note!
const { folderKeys } = await openNote(laptop, note)
console.log(view.current.get('listing/maths')!.fields.body, (await openEntry(view.current.get('notes/lesson')!, folderKeys)).body)
```

The import path is `@foundationforest/hosts`, built to `dist/` with types; the keys are keys/'s.
`readFolder` reads every host and lists any that failed in `failed`; every request goes through the
caller's own `fetch` if given, and, given `redirect: 'error'`, refuses a host that redirects.

## Run it

```
npm ci && npm run build      # at the root: keys/ and hosts/, among the rest, to dist/
cd hosts
npm run check                # type-check
npm test                     # everything, on loopback
npm run measure              # the numbers in What it costs
node test/vectors.ts         # print the test vectors
npm run main-key-proof       # make test/main-key-proof.json again
```

Node 22.18 or later. Built from existing pieces, unchanged: `@noble/hashes`, `@scure/base` and
`canonicalize`, with keys/'s keys and locking.

`test/` runs everything against a minimal in-memory host that chooses nothing of its own
(`test/host.ts`), tries to break each promise, merges profile entries made apart, and recomputes
the vectors in `test/vectors.json` with a second implementation of each step.

## Promises

- **An entry checks the same wherever it comes from.** One spelling of its text, its blocks and
  their lengths, and strict signatures: a host cannot forge or change an entry, only withhold it.
- **Every reader computes the same view from the same entries,** wherever they came from and in
  whatever order. Its clock matters only to hold back entries dated more than ten minutes ahead.
- **Only a folder's main key, and the access keys its profile entry lists with `write`, write in
  it.** Only the main key writes the profile entry; a host takes any other entry only when such a
  key that has not ended signed it; and a reader counts one an ended key signed only when it is
  dated at or before its `end`.
- **A person can always move.** A folder's id is its main key's fingerprint, not a host's address.
  A host never refuses a profile entry for a folder it holds, no larger than the one it holds, by
  its own choice, though it may refuse a folder's first, so joining a host can cost.
- **A host holds nothing secret of the people it serves, and opens nothing locked.** It has no
  keys, no sign-up and no login, and cannot open a locked entry, a locked file or a note.

## Limits

- A host can withhold any entry, or the whole folder; a reader reads every host the folder names.
- A key with `write` can write any path but `profile`, `proof/` included, until it is ended.
- What a key could open, it keeps: ending it locks nothing again, and its old note opens every
  locked entry locked before it ended.
- A key's `end` is what the owner states; no host checks it against its clock.
- A stolen key's entries dated before its end still count for a reader that also reads a host the
  folder does not name.
- Entry times are the writer's: a host checks them only against its ten-minute allowance.
- Rights are only added: to take one away, end the key and list a new one.
- What an ended key wrote reaches a new host only when a live key writes it again.
- Starting again stops every entry dated before the start from counting, the person's own among
  them.
- Each ended key stays in the profile entry for good: about 3.9 KB each.
- Knock keys and the conversation rights exist, and nothing here uses them yet.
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
- Checking signatures in JavaScript is slow: about 7 ms an entry, so a busy host or index checks
  them in native code.

## FAQ

**Why does a folder live at its main key, not at its profile id?**
A host checks signatures and no proof. The main key's fingerprint is something it checks from the
profile entry alone; that a folder is a profile is the main key proof's, which readers and indexes
check.

**Why are public keys and notes text in the profile entry, not bytes beside it?**
Measured, bytes would save 3.6% of a profile entry with one key and 6.3% with two (What it costs),
and every reader would need a map from the text's list to the bytes. Text keeps one place to read.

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
