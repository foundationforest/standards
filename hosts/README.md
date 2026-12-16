# hosts

Part of [Forest's standard](../README.md). Down: [conversations](conversations/README.md).

## In short

- **What:** How a profile's folder is written, kept and read. A folder is everything a profile has said: its listings, reviews and files, each a small signed entry. A host keeps folders online and serves them to anyone, with one public feed of everything it holds, so any index can read all of it.
- **Why it is a shared rule:** A platform keeps your listings and reviews in its own database, so leaving means losing them. Here a folder belongs to a key only you hold, not to the host, and every host answers the same requests. So a folder can sit at several hosts at once, and move between them whole.
- **Makes impossible:** Faking or changing an entry: every reader checks every signature itself, so nobody has to trust the host. Writing to your folder without one of your keys. And a host that follows these rules never refuses the update that says you are leaving: the host check tests it. ([Promises](#promises))
- **Leaves open:** what a host charges, how much it takes, how long it keeps things, and which folders it accepts. Those are each host's own, in plain sight.
- **Stops:** A host can still hide an entry, so a reader asks every host a folder names. A host sees which folders each reader asks for, and when. Deleting is a request: whoever already copied something public still has it. ([Limits](#limits))
- **Try it:** build at the root, then `cd hosts && npm test`. `npm run check-host -- <address>` checks any running host against these rules.
- **Next to it:** [conversations](conversations/README.md), how profiles talk through a host. One that follows it: [services/host](https://github.com/foundationforest/services/tree/main/host).

## What it is

How a profile's folder is written, kept on hosts and read: its entries, public or locked; its
profile entry, which lists its access keys and what each may do; its files; and the host API every
host answers. A folder lives at its main key: its folder id is that key's public key. An entry is a
small signed value at a path. Hosts serve folders to anyone, and every reader checks every signature
itself, so a host can withhold an entry but never forge one. This README is the standard: `src/`
does every MUST in it (MUST and MAY as in RFC 2119), and `test/` checks it. A code in
brackets is the error a refusal gives (`CODES`, in `src/codes.ts`, for apps to import).

## How it works

### Folders

A folder is every entry signed for one main key, one current entry per path. Its id, the **folder
id**, is the main key's public key ([keys](../keys/README.md#the-main-key)), 32 bytes in base58: no
sign-up, no registry, and anyone who knows it reads the folder, at the hosts its profile entry
names. It is not a profile id, so a host checks a profile entry from the entry alone; a profile id
is a claim only a verification proof backs, which readers check (Proofs).

| Path | What it holds | Written by |
|---|---|---|
| `profile` | the profile entry: hosts, label, keys (The profile entry) | the main key |
| `proof/…` | proofs: `proof/verification/<key>` (Proofs) | an access key with `write` |
| any other | anything the writer chooses: a market's listings and reviews, an app's own entries | an access key with `write` |

- A path is 1 to 4 segments separated by `/`, each `[a-z0-9][a-z0-9._-]{0,63}`, at most 256 bytes:
  room for `proof/verification/<key>` and one level more, few enough that a host can index every
  prefix. `profile` is a single path: `profile/<anything>` is refused.
- Apart from `profile` and `proof/`, paths and bodies are the writer's. The main way is the paths
  and bodies of the market the label names, which
  [shapes](https://github.com/foundationforest/shapes) keeps. Readers MAY ignore a first segment
  they do not know.
- An entry sits in the folder of the profile that wrote it, so the profile a review is about cannot
  erase it; the one who wrote it can.

### Entries

An entry is three blocks, each its length in 4 bytes, big-endian, then its bytes:

| Block | What it holds |
|---|---|
| the text | the entry's canonical text, UTF-8 |
| the locked bytes | empty, unless the entry is locked (Locked entries) |
| the signature | the access key's signature, or the main key's signature on the profile entry |

```
{ "v": 1, "folder": <folder id>, "path": <path>, "time": <ms since 1970>,
  "key"?: <access key id>, "body"?: <object>, "locked"?: <folder key count>, "files"?: [ … ] }
```

- **What is signed** is the first two blocks with their lengths: the text and the locked bytes. The
  **id** is lowercase hex of the SHA-256 of what is signed, so the same entry has one id however its
  signature is spelled. The locked bytes and the signature travel as raw bytes beside the text, so
  the text stays readable as it is.
- **`v`** is 1, read before anything else [`version`], so a later version's new fields are refused
  as a version, not as a shape. No field but those above is allowed. `time` is whole milliseconds,
  0 to 2^53 − 1, the writer's. **An entry with no `body`**, and not locked, is a delete: it deletes
  its path.
- **`key`** is the id of the access key that signed ([keys](../keys/README.md#access-keys)): every
  entry's but the profile entry's [`key`]. The profile entry, deletes included, names no key: the
  main key signs it and no other, and its public key is the folder id.
- **Canonical text.** RFC 8785 (JCS) over a narrowed JSON. Strings have no lone surrogates;
  numbers are whole, within ±(2^53 − 1), so money and coordinates are decimal text (`"30"`,
  `"38.72"`); arrays have no holes; object keys match `^[a-z][a-zA-Z0-9]{0,63}$`; nesting is at most
  16 deep, which every JSON parser handles and a reader walks cheaply. A reader MUST re-serialize
  what it parsed and refuse the entry unless the result equals the bytes it received. Raw values in
  the text are base64url without padding, in their one spelling.
- **An entry says what it is by its own fields,** `folder` and `path`, so its signature is never
  something else's: replayed into another folder or path, it fails.

### Which entry counts

A reader's view of a folder is a pure function of the entries it holds and its clock `now`
(`viewFolder`). A is newer than B if `A.time > B.time`, or the times are equal and `A.id > B.id`.

1. Entries dated after `now + 600,000` are held back: ten minutes is room for clocks a few minutes
   apart, and short enough that a date far ahead cannot win a path for long.
2. The current profile entry is the newest at `profile` signed by the main key whose public key is
   the folder id.
3. Any other entry counts when an access key the current profile entry lists with `write` signed
   it and, if the key ended, it is dated at or before the key's `end`.
4. At each path, the newest entry that counts is current.
5. A delete stays current at its path.
6. A delete at `profile` deletes the folder: nothing else counts.
7. Nothing dated before the current profile entry's `start` counts.

Beyond step 1, readers check no clock. An app dates an edit later than what it replaces, so a slow
clock never makes it lose.

Copies of one entry from several hosts share its id, which does not cover the signature, so they can
differ in their signatures alone: a reader checks each copy, and one that does not check never
stands in for one that does, in whatever order they came. Where two check, `viewFolder` keeps the
one whose signature sorts first as bytes: either is the same entry.

### The profile entry

The entry at `profile`, written by the main key only and never locked [`shape`], describes the
folder; it is the one body every host reads.

```
{ "hosts": [<origin>, …], "label"?: <text>,
  "knock"?: { "count": <n>, "key"?: <public encryption key> }, "folderKey"?: <n>,
  "start"?: <ms since 1970>,
  "keys"?: [ { "id", "signing", "encryption"?, "note"?, "rights": [ … ],
               "end"?: <ms since 1970> }, … ] }
```

- **`hosts`** is 1 to 8 distinct origins, `https://host[:port]`, lower case, no path (`http` only
  on loopback, for tests): at least one, so the folder lives somewhere, and few, since a reader
  reads each. Each holds the whole folder: an app writes every entry to every one, the profile entry
  first. Moving is copying the folder to the new host: its profile entry, naming the new host, then
  every entry and file, though what an ended key wrote only where a live key writes it again
  (Limits).
- **A host holds a folder** while the profile entry it has for the folder names it. Leaving a host
  is a profile entry that no longer names it, written to every host, that one included. Of a folder
  it does not hold (it left, its profile entry there is a delete, or it never named the host), a
  host keeps one entry, that profile entry, so an older one that names it cannot come back: it takes
  and serves no other entry and no file, those the profile entry names included. Beyond entries,
  [conversations](conversations/README.md) has it keep the knock ids it closed, and what a
  service keeps for itself, such as a balance, is its own. A newer profile entry that names the host
  again is joining, the host's own choice (Hosts), and coming back is moving there again.
- **`label`** is for markets: the label as keys/'s recipe took it. A host checks only that it is
  text. Nothing checks that it belongs to this folder; a verification proof carries its own profile
  id and names its folder, and a reader checks it for the label stated here (Proofs).
- **`knock`** is the folder's knock key ([keys](../keys/README.md#knock-keys-and-folder-keys)): its
  count, and its public encryption key while the folder takes knocks; counts only go up (Updates),
  so a folder that took knocks cannot drop the field to stop. Its secret, the knock secret,
  opens knocks. The knock key and the rights `read-conversations` and `write-conversations` (Access
  keys) are for conversations, which [conversations](conversations/README.md) explains.
  **`folderKey`** is the count of the current folder key, the one new entries are locked with.
- **`start`** is when the folder started again, at or before the profile entry's own `time`:
  nothing dated before it counts.
- **`keys`** lists the access keys (Access keys).
- A market adds its own fields beside these. No rule treats any label specially.

A host checks every field above and refuses a profile entry where one is not as above
[`profile`]; the rest is a reader's, and a market's.

### Access keys

An access key is made from the main key's secret and a random id
([keys](../keys/README.md#access-keys)), so that a device, an AI app, a service or another person
can act for the folder. The profile entry lists each one as text, one place to read with no map to
bytes beside it (What it costs): its id, its two public keys in base64url (`signing`, and
`encryption`, which a key that has not ended must give), its rights, its note, and `end`, once it
ended.

| Right | The key |
|---|---|
| `read` | is handed the folder keys in its note, so it opens the folder's locked entries |
| `write` | writes any entry in the folder but `profile`: an entry it signs, naming its id in `key`, counts |
| `read-conversations` | is handed the knock secrets in its note, and lists and removes the folder's knocks ([conversations](conversations/README.md)) |
| `write-conversations` | writes in the folder's conversations: an item it signs counts as the folder's ([conversations](conversations/README.md)) |

- A right the reading code does not know grants nothing. A listed key with a field it does not know
  fails the whole profile entry [`profile`]: the field could be a limit, which code that skipped it
  would not keep. A key is listed once.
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
  entry's `time`. An ended key keeps its `signing` key, so what it wrote still checks; its
  `encryption` key and note may go. A host takes nothing more it signs, whatever date it carries;
  what it dated at or before `end` still counts.
- **Moving on.** Ending a key with `read` that held the current folder key moves the folder to the
  next folder key count; ending one with `read-conversations` moves the knock key to the next count,
  with no `key` while the folder takes no knocks, so a knock key listed later is one the ended key
  never held. Every key not ended gets a new note (`endKey`); a merge that ends such a key does the
  same (`mergeProfiles`).

### Updates

A host that has a profile entry for a folder takes the next one only where it goes forward
[`backward`] (`checkUpdate`), so a device that missed an update cannot bring back a key another
device ended:

- every key the held entry lists is still listed, with the same `signing` key, the same
  `encryption` key (or none, once ended), and every right it had: an id keeps its keys;
- a key the held entry ended stays ended, at the same time or earlier;
- `start`, `folderKey` and the knock key's count are each the same or higher;
- a delete may follow anything; after a delete, a profile entry is taken only if its `start` is
  later than the delete's `time`.

Two profile entries made apart, on two devices, merge into one that goes forward from both
(`mergeProfiles`: every key either lists, with every right either gives it and the earlier end; the
later start; the higher counts; the rest from the newer), and a host that missed an update takes the
next, since what goes forward from an update goes forward from the one before it too. Two that list
one id with other keys do not merge, and a delete merges with nothing: after one, the next profile
entry starts later.

Not across a delete: a start after one need not go forward from what came before it, so a host that
missed the delete answers `backward`. The app then sends that host a delete dated before the start
and after the profile entry the host holds, then the start again: the host takes both, the start as
joining (The profile entry). A host that has the start answers that delete `older`, and no reader's
view changes.

The first profile entry a host sees for a folder has nothing to go forward from, so these rules
pass it as it comes; whether the host takes it is joining, its own choice (Hosts). No host checks an
`end` against its own clock.

These rules are a host's. A reader runs none of them: its view takes the newest profile entry the
main key signed (Which entry counts), forward or not, so it trusts the main key, not the history.

### Locked entries

Only the folder's own keys open a locked entry's body. Its text has `locked`, the count of the
folder key it is locked with, in place of `body`; its locked bytes are `lockWith(folder key,
canonical text of { body, files? })` ([keys](../keys/README.md#locking)); and its signature covers
the text and the locked bytes, outside the lock (`lockedEntry`, `openEntry`).

- A host checks it like any other entry, without opening it (Limits).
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
  (`PUT /v1/files/<sha256>`, `upload`). A host takes them only while a current entry of a folder it
  holds names them, with that type and size, so a file needs no signed request of its own. It serves
  them only while one does.
- **Fetch.** Anyone fetches a file from the folder's hosts (`GET /v1/files/<sha256>`, `fetchFile`),
  with nothing to sign. A host MAY answer with a redirect to the bytes, such as a short-lived link
  into a bucket. `fetchFile` follows three redirects at most, each to https (http only on loopback)
  and each through the caller's own `fetch`, so whatever that `fetch` checks, such as refusing
  private addresses, it checks on every hop. In a browser, which hides where a redirect leads, the
  browser follows it. The reader checks the bytes' SHA-256 wherever they came from, and skips a host
  that serves other bytes.
- **A locked entry names locked files only.** Each is the file's bytes locked with a key made for it
  alone (`lockFile`: `newKey`, then `lockWith`), named outside by the locked bytes' hash and size
  and the type `application/octet-stream`. Inside, what the entry locks names the same files in the
  same order, each exactly `{ "sha256", "type", "size", "key" }`: `sha256` and `size` as outside,
  `type` the file's real type, and `key` the file's key, 32 bytes in base64url (`openFile`). The key
  is the file's own, so a new version of the entry names the same file without uploading it again.

### Proofs

Proofs are entries at paths whose first segment is `proof`, written like any other. The standard
defines one: the verification proof at `proof/verification/<key>`, one entry per verifier key
([verifiers](../verifiers/README.md#the-verification-proof)). A host checks no proof. A reader
ignores a path under `proof/` it does not know.

### Hosts

A host is an origin that answers the host API, however many machines stand behind it. It knows its
own origin, from its settings, and checks each request by what the request carries: an entry by its
signature, a file by the entry that names it, with a payment if it charges. It reads no body but the
profile entry's, and of the rest only each entry's `files`. It needs nothing from an index or
another host.

| Request | Body, and its `content-type` | Answer |
|---|---|---|
| `POST /v1/entries` | entries back to back, `application/octet-stream` | 200, `application/x-ndjson`: one `{i, id?, ok, error?, message?, payment?}` a line, a refused entry's too |
| `POST /v1/folder` | `{ "folder": <folder id>, "paths"?: [<path>, …], "after"?: <cursor> }`, `application/json` | 200, `application/octet-stream`: that folder's entries after the cursor, in the order taken |
| `GET /v1/entries?after=<cursor>` | none | the same, for every entry the host holds after the cursor |
| `PUT /v1/files/<sha256>` | the raw bytes, their type | `{ok, error?, message?, payment?}`, `application/json`: 200 when taken, 400 when refused, 413 when too large, 503 when busy |
| `GET /v1/files/<sha256>` | none | 200, the bytes, with the type they came in with, or a redirect to them (Files); or 404 |

[conversations](conversations/README.md) adds six more, for conversations, knocks and flags.

- A folder is read by POST, its folder id in the body, since the proxies and platforms in front of
  a host log URLs. A host holds only what counts, so that is what both reads serve: of a folder it
  does not hold, the profile entry it keeps. A path asked matches itself and every path under it;
  `readFolder` always asks for `profile` too.
- A refused entry is a line of a 200, its code in `error`; a status other than 200 says the request
  itself was not taken.
- A client sends a cursor as a whole number from 0, in decimal; none is 0, the start. A page's
  header `forest-cursor` is the last sequence number on it, or, on an empty page, the cursor asked
  with; the next page is after it. A page gives entries back to back, at least one while there is
  one, however large; an empty page is the end.
- A host MAY take only so many entries in a request: one with more gets one [`batch`] result, and
  one with more bytes than it takes, 413. `write` sends it again in halves.
- A host MAY answer any request 503, busy, with `Retry-After` in whole seconds, as long as it does
  so before reading the request's body: nothing has been done, the payment included, so sending it
  again is safe. Each call of the package that sends a request waits that long, if 30 seconds or
  less, and sends the same request once more. Asked to wait longer, or answered 503 again, it gives
  back the 503.
- A host that cannot be reached gets no code from itself: `write` and `upload` give that host
  [`unreachable`], with the reason.

**Payment.** A request that writes, `POST /v1/entries` or `PUT /v1/files/<sha256>`, MAY carry one
header, `forest-payment`. What it holds, what the host charges for and how it is paid are the
host's own. A host that charges MAY refuse what comes without a payment it takes, by its own choice
[`refused`], where the steps below let it. `write` and `upload` take a `payment`: a function given
the host's origin and the bytes one request carries, called for each request, whose answer, if any,
is that request's header. On the way back, a refusal MAY carry one field, `payment`, beside its code
and message: what it holds is the host's own, as the header's is, and `write` and `upload` give it
as it came.

`checkEntryIn` does steps 2 to 4 below, against the host as it stands (`Here`): its clock, its
origin, and lookups into what it holds that answer at once, so a host checks and keeps in one
synchronous step. It takes an entry the host has already read (`readEntry`, step 1; `refusal` turns
what it throws into an answer) and gives the host's answer where it stops: a refusal, or `already
here`. The host's own code does the rest: its sizes and the refusals it chooses (step 5), and
dropping what no longer counts once it keeps something.

**Taking an entry in**, in this order:

1. Reading it (`readEntry`): the checks below, in order, the first that fails giving its code.
   The signature itself is checked in step 3 or 4.

   | The check | Code |
   |---|---|
   | the bytes are three blocks (Entries) | [`shape`] |
   | the text is UTF-8, of the narrowed JSON, in its canonical spelling | [`canonical`] |
   | it is an object | [`shape`] |
   | `v` is 1 | [`version`] |
   | no field but those of Entries; `folder` is a folder id | [`shape`] |
   | `path` is as Folders says | [`path`] |
   | `time` is as Entries says | [`time`] |
   | at `profile`: no `key` | [`unlisted`] |
   | at `profile`: no `locked` | [`shape`] |
   | at any other path: `key` is an access key's id | [`key`] |
   | `body`, if any, is an object | [`body`] |
   | `locked`, if any, is a whole number from 1, with no `body` | [`shape`] |
   | `files`, if any, is as Files says, and not on a delete | [`files`] |
   | at `profile`: the body is as The profile entry says | [`profile`] |
   | there are locked bytes when, and only when, the text has `locked` | [`shape`] |
   | the signature is not empty | [`signature`] |

2. `time ≤ now + 600,000` [`future`]. Then an entry the host holds already, by its id, is `already
   here`, before its signature is checked: the host checked the copy it holds, and another copy
   changes nothing it holds.
3. The profile entry: the folder's main key signed it [`signature`]; it is newer than the one the
   host holds [`older`], and goes forward from it (Updates) [`backward`].
4. Any other entry: the host holds its folder [`elsewhere`], whose current profile entry there lists
   the key with `write` and no `end` [`unlisted`]; that key signed it [`signature`]; and it would
   become current, dated at or after `start` and newer than the entry the host holds at its path
   [`older`].
5. A host MAY refuse an entry larger than it takes [`size`], or by its own choice [`refused`], or
   because it stopped the folder writing there [`stopped`]. It MUST NOT refuse a profile entry for a folder it holds, no larger than the one it holds, so a
   person can always leave, or make an update that does not grow. A profile entry that makes it hold
   a folder, the folder's first or one coming back, is joining, its own choice, so joining can cost.
   Only after step 1 does a host know whether an entry is a profile entry, and for which folder.

Then it drops what no longer counts, by Which entry counts: the entry the new one replaces; on a
profile entry after which it does not hold the folder, every other entry of the folder (The profile
entry); on a later `start`, every entry dated before it; on an earlier `end`, what that key dated
after it; and every file no current entry of a folder it holds names.

**Taking a file in**: a declared size larger than the host takes gets 413, unread; then, in order:

1. `content-type` is a media type [`shape`].
2. A current entry of a folder this host holds names the hash in the path [`unnamed`], with this
   type and size [`shape`].
3. The bytes' SHA-256 is the hash in the path [`hash`].
4. Bytes the host holds already are `already here`.
5. The host's own choice allows them, by their size, their type, or what the folder holds already
   [`refused`].

**What a host chooses**, and says where it describes itself:

- **Sizes:** the largest entry and file; how many entries a request may carry; how many, and how
  many bytes, a page holds. A client sends a refused request again in halves and follows the cursor;
  a reader MAY skip anything it finds too big, more than 1 MiB an entry unless told otherwise.
- **Joining:** whether it takes a profile entry that makes it hold a folder, and at what price.
- **Types:** which file types it takes. A locked file's is always `application/octet-stream`, so a
  host that refuses that type takes no locked file.
- **The rest:** rate limits (a host at its limit answers busy, 503), logging and storage.

### The host check

Any host can check that it answers the host API: `npm run check-host -- <origin>`, or `checkHost`
from code. It writes from two folders of one seed, labelled `check/a` and `check/b`, with access
keys it makes, sends each of the five requests, and checks every answer and every code a host
answers. Each of its eight checks comes back ok, failed, or unchecked where a refusal the host made
by its own choice (`refused`, `size`, `batch`, 413, or a 503, which the check does not wait on)
stopped it: only what breaks the host API fails. Without `SEED`, each run's folders are new to the
host; `SEED`, 64 hex characters, gives a seed whose folders each run uses again, so a host does not
pile up check folders. A run first deletes each check folder the host has a profile entry for and
starts it again, with new keys and its knock key's count past the one before, so the profile entry
does not grow from run to run; after the delete the host does not hold the folder, so every run
joins. On a host that charges, to join or to write, `checkHost` takes the host's `payment`.

### What it costs

Measured by `npm run measure` on Node 22.23, a 4-core Xeon at 2.10 GHz; sizes are on the wire.

| What | Size |
|---|---|
| The smallest entry (a delete) | 212 bytes |
| A listing with a short body | 264 bytes |
| A locked entry with a short body | 291 bytes |
| The profile entry, one access key | 20,837 bytes |
| The profile entry, two access keys | 24,356 bytes |
| Each more live key, with its note | 3,519 bytes |
| Each more ended key | 229 bytes |

| Step | Time |
|---|---|
| Signing the profile entry | 79 ms |
| Checking it | 5.3 ms |
| Signing any other entry | 1.3 ms |
| Checking it | 1.5 ms |
| A view of a folder of 100 entries, every signature checked | 116 ms |

Public keys and notes are base64url in the text: as bytes beside it they would save 4.1% of a
profile entry with one key and 7.0% with two, since the main key's 17,088-byte signature is most of
it.

## Use it

```ts
import { accessKey, mainKey, newAccessKeyId, newSeed } from '@foundationforest/keys'
import { entry, folderIdOf, giveNotes, keysOf, listKey, lockedEntry, openEntry, openNote, profileEntry, readFolder, write } from '@foundationforest/hosts'

const host = 'https://host.example'

// A profile's folder lives at its main key. Its profile entry lists a laptop's access key, which
// reads and writes; the laptop's note hands it folder key 1.
const main = await mainKey(newSeed(), 'tutoring/tutor')
const id = newAccessKeyId()
const laptop = await accessKey(main.secret, id)
const body = await giveNotes(main.secret, { hosts: [host], folderKey: 1, keys: [listKey(laptop, id, ['read', 'write'])] })
const profile = profileEntry(main, body, Date.now())
const note = await openNote(laptop, keysOf(profile.fields.body).find((k) => k.id === id)!.note!)
const as = { folder: folderIdOf(main.publicKey), id, key: laptop }

// The laptop writes a listing (its fields are its market's) and a locked entry. Anyone reads the
// folder and checks every signature; the note opens the locked entry.
const lesson = await lockedEntry(as, 'notes/lesson', { text: 'chapter 4' }, Date.now(), { count: 1, key: note.folderKeys.get(1)! })
await write([host], [profile, entry(as, 'listing/maths', { about: 'calculus, 30 an hour' }, Date.now()), lesson])
const view = await readFolder([host], as.folder, Date.now())
console.log(view.current.get('listing/maths')!.fields.body, (await openEntry(view.current.get('notes/lesson')!, note.folderKeys)).body)
```

The import path is `@foundationforest/hosts`, built to `dist/` with types; the keys come from
keys/. `readFolder` reads the hosts given and every host the folder's profile entry names, lists
any that failed in `failed`, and what it refused from each, larger than it takes or of a later
version, in `refused`; every request goes through the caller's own `fetch` if given, and,
given `redirect: 'error'`, refuses a host that redirects. A host reads a request's entries with
`splitEntries`, from the root.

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
```

Node 22.18 or later. Built from existing pieces, unchanged: `@noble/hashes`, `@scure/base` and
`canonicalize`, with keys/'s keys and locking.

`test/` runs everything against the test host (`src/test-host.ts`), tries to break each promise,
merges profile entries made apart, leaves a host and comes back, runs the host check against hosts
that break the host API, recomputes the vectors in `test/vectors.json` with a second implementation
of each step, and imports each export by the package's name, as an outside user does, from `dist/`.

## Promises

- **An entry checks the same wherever it comes from.** One spelling of its text, its blocks and
  their lengths, and strict signatures: a host cannot forge or change an entry, only withhold it.
- **Every reader computes the same view from the same entries,** wherever they came from and in
  whatever order. Its clock matters only to hold back entries dated more than ten minutes ahead.
- **Only a folder's main key, and the access keys its profile entry lists with `write`, write its
  entries.** Only the main key writes the profile entry; a host takes any other entry only when such a
  key that has not ended signed it; and a reader counts one an ended key signed only when it is
  dated at or before its `end`.
- **A person can always move.** A folder's id is its main key's public key, not a host's address.
  A host never refuses a profile entry for a folder it holds, no larger than the one it holds, by
  its own choice, though it may refuse one for a folder it does not hold, so joining a host can
  cost.
- **A host holds nothing secret of the people it serves, and opens nothing locked.** It has no
  keys, no sign-up and no login, and cannot open a locked entry, a locked file, a note, a
  conversation's item or a knock.

## Limits

- A host can withhold any entry, or the whole folder; a reader reads every host the folder names.
- A reader reads every host a profile entry names, which its owner chose: a reader on a server, such
  as an index, can be pointed at a private address, so it guards its own fetches.
- A key with `write` can write any path but `profile`, `proof/` included, until it is ended.
- What a key could open, it keeps: ending it locks nothing again, and its old note opens every
  locked entry locked before it ended.
- The owner states when a key ended, and no host checks it: a key can be ended as of an earlier
  time, and what it sent after then stops counting. Whoever kept the profile entry they checked an
  entry against holds the owner's signed word that the key was live then, and the gap between an
  end time and its profile entry's own time is public.
- A stolen key's entries dated before its end still count for a reader that also reads a host the
  folder does not name.
- Entry times are the writer's: a host checks them only against its ten-minute allowance.
- Hosts given the same entries in another order can hold different things until the app sends again
  what a host refused; readers still compute one view from the same entries.
- Rights are only added: to take one away, end the key and list a new one.
- What an ended key wrote reaches a new host only when a live key writes it again.
- Starting again stops every entry dated before the start from counting, the person's own among
  them.
- After a delete no host holds the counts: a folder started again at a folder key's or knock key's
  count it used before is open to keys that held it, so an app starts again past the highest.
- Each ended key stays in the profile entry for good: about 230 bytes each.
- A host keeps only the newest entry at each path; older history is in the app's copies, or
  nowhere.
- A delete is a request: whoever fetched what was public has it.
- A host a folder left keeps its last profile entry, so it still shows the folder's keys and the
  hosts it moved to.
- Nobody but the key a note is for checks it: a note missing a folder key shuts that key out of the
  entries locked with it.
- No forward secrecy: a folder key that leaks opens every entry locked with it that a host or a copy
  still holds.
- A locked entry shows that it exists, its path, its time and its size, and a locked file its size:
  never what they are.
- A file is only as true as its hash: a host checks the hash and the size, never the type.
- A host sees which folders each reader asks for, and, like anyone on the path, each request's
  network address and time, which can link a reader's reads, and a writer's folders, to each other.
  Nothing here hides them; an Oblivious HTTP relay (RFC 9458) would hide the address from the host,
  not the timing.
- Checking signatures in JavaScript is slow: about 1.5 ms an entry, so a busy host or index checks
  them in native code.
- Access keys sign with Ed25519, which is not post-quantum ([keys](../keys/README.md#limits)).

## FAQ

**Why do the update rules pass a folder's first profile entry, even an old one?**
A host has nothing to compare it with. An old one planted at a host the folder never named does not
name that host, so the host does not hold the folder: it keeps that one entry, and takes and serves
nothing else of it (The profile entry).
