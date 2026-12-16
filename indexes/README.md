# indexes

Part of [Forest's standard](../README.md).

## In short

- **What:** What every index must publish, and what you can prove with it. An index reads the hosts and gives each profile numbers, such as how many reports and how much trust. It publishes them as two signed lists. From those lists your device makes two proofs: one adds up the reports on your profiles in the markets the index counts, the other carries your trust from one profile to another.
- **Why it is a shared rule:** Your profiles are not linked, so an index cannot know that the tutor and the seller are one person. Without these proofs a cheat could hide behind a clean profile. With them, reports and trust follow the person, and the proof does not tell the index which profiles are yours. And because every index publishes its lists the same way, any app can make these proofs for any index.
- **Makes impossible:** Leaving one of your verified profiles out of a reports total, in a market the index counts. Learning from a proof which profiles it counted, beyond what rare numbers give away. ([Promises](#promises))
- **Leaves open:** everything about ranking. Which hosts an index reads, which verifiers it counts, what its numbers mean and how it orders results are each index's own choice. The standard fixes how the two lists are published and proved, not what an index writes in them. For one way to do it, read [the index we run](https://github.com/foundationforest/services/tree/main/index).
- **Stops:** A list is only as true as its index: an index can write any number it likes, in the open. Where few people share the same numbers, the numbers themselves can point at a profile. The setup is one party's, as in verifiers. A person checked on two seeds has two totals. Not audited. ([Limits](#limits))
- **Try it:** build at the root, then `cd indexes && npm run fetch && npm run compile && npm test`. Compiling needs circom 2.2.3.
- **One that follows it:** [services/index](https://github.com/foundationforest/services/tree/main/index).

## What it is

What an index publishes, and what a person proves with it. An index reads folders from the hosts it
chooses and publishes two lists, each signed with its index key: a reports list, one number for
each profile id it lists, and a trust list, three. What the numbers mean is the index's. An app
takes a list in whole, and from it the person's device makes two proofs, each kept in the folder of
the profile it is shown on: a reports proof, which adds up the reports the list holds on all of the
person's profiles, label by label, and a trust proof, which shows on one profile the numbers the
list holds for another of theirs. Neither says which other profiles are theirs. This README is the
standard; the library in `src/` follows it, and `test/vectors.json` pins its answers.

## How it works

| | What it is | Kept where | Who reads it |
|---|---|---|---|
| **Index key** | The key an index signs its lists with | Published by the index | Anyone |
| **Reports list** | One number for each profile id the index lists, and the labels a reports proof walks, signed | Served by the index | Any app, whole |
| **Trust list** | Three numbers for each profile id the index lists, signed | Served by the index | Any app, whole |
| **Reports proof** | The reports this list holds on the profiles this seed gives under its labels, added up; this profile id is one of them; made for this folder | The folder | Anyone who reads the folder |
| **Trust proof** | The numbers this list holds for the profile this seed gives under that label; this profile id is another of them; made for this folder | The folder | Anyone who reads the folder |

Anyone with an index key can publish lists, and whoever does is an index. Only the person's device
makes the proofs: each takes the proof secret ([keys](../keys/README.md#the-recipe)).

### Numbers and spellings

- **`BN254_R`, a text's hash and a proof's 256 bytes** are as in
  [verifiers](../verifiers/README.md#numbers-and-spellings). The label hash is the hash of
  `forest/profile/<label>`.
- **A profile id's number** in a list is its lowest 252 bits. A profile id takes 254 bits, and
  circomlib's comparators take numbers no wider than 252. Two profile ids with one number would
  share a line: finding two takes about 2^126 hashes, and an app refuses a list that holds both.
- **In JSON**, a number a list holds and a total are whole numbers; a root and a hidden sum are
  decimal text with no leading zeros; bytes are base64url without padding; a time is whole
  milliseconds since 1970. A reader refuses any field of the standard's in any other spelling.

### The index key

An ordinary signing key: Ed25519 (RFC 8032), checked by keys' one rule
([keys](../keys/README.md#signatures)).

- **Its secret** is 32 bytes; how an index makes them is its own (`indexKey`).
- **The key** is its public key's 32 bytes in lowercase hex, 64 characters, so that it is one
  segment of a folder's path.

### The signing

What an index signs with a list's root: signed text, framed as
[conversations](../hosts/conversations/README.md#conversations) frames it. Three blocks, each its length
in 4 bytes, big-endian, then its bytes: the text, an empty block, and the index key's signature,
which covers the first two with their lengths.

```
{ "v": 1, "time": <ms>, "reports": { "root": <decimal text>, "labels": [<label>, …], "days": <n> } }
{ "v": 1, "time": <ms>, "trust": { "root": <decimal text>, "days": <n> } }
```

- **The text** is canonical JSON ([hosts](../hosts/README.md#entries)), exactly these fields. Its
  kind's own field, `reports` or `trust`, is in no other text the standards sign, and a reader
  refuses any field more, so no entry, item, request or handshake reads as a signing, nor a signing
  as one of them.
- **`time`** is when the index signed, its own word. **`days`** is how many days after `time` the
  index counts a proof made on it; the number is the index's.
- **`root`** is the list's root, from 1 to `BN254_R` - 1: the last of 20 Poseidon hashes, never 0.
- **`labels`**, in a reports signing only, are the labels a reports proof walks: one or more texts,
  in order, each once. Which labels, and in what order, is the index's.

### The lists

- **A line** is a profile id and its numbers: one for a reports list, three for a trust list, each
  a whole number below 2^32.
- **A leaf** is `Poseidon(number, next, numbers…)`, `next` being the next line's number: three
  inputs for a reports list, five for a trust list, so neither list's root holds the other's leaves.
  Leaves are sorted by number. The first leaf is number 0 with 0s, below every profile id; the last
  leaf's `next` is 2^252, above every one.
- **The tree**: the leaves, then 0s, fill a tree of depth 20, each node `Poseidon(left, right)`,
  the facts list's recipe ([verifiers](../verifiers/README.md#the-facts-list)), deeper. Its root is
  the one signed. A list holds up to 2^20 - 1 lines.
- **Exactly one leaf answers for any profile id:** its own line, or else the line just below it,
  which shows it is not listed. A profile id the list does not hold counts 0, so a reports list need
  hold only profiles with reports.
- **Served** at `GET <origin>/v1/reports` and `GET <origin>/v1/trust`, as
  `application/octet-stream`: four blocks, the signing's three, then the lines back to back, each
  the profile id's 32 bytes and its numbers, 4 bytes each, big-endian, in any order
  (`listBytes`). How an app learns an index's origin and key is its own.
- **One signing for everyone:** an index signs a list when it changes, or on a schedule, and serves
  the same bytes to everyone. A proof's entry shows its signing, so a signing made for one download
  would show which download a folder's proof came from (Limits).
- **An app takes it in whole** (`readList`), so the index never learns which line is the person's.
  It checks the signing with the index key and builds the tree from every line. It refuses another
  framing, another key, a line cut short, a profile id at or above `BN254_R`, two lines for one
  number, a line whose number is 0, more than 2^20 - 1 lines, and a root other than the one signed.

### The reports proof

It proves, showing neither the proof secret, nor which profile ids it counts, nor how the reports
split across the labels: *for each of these labels, the profile my proof secret gives under it: the
reports this list holds on it are counted, 0 where it holds none, and add up to this total; this
profile id is the one my proof secret gives for this label; and I made this for this folder*.

[`proof/reports/reports.circom`](proof/reports/reports.circom), `Reports(4, 20)`: four slots, each
a label, one proof for every four labels.

| | Signals |
|---|---|
| Private | `secret`, the proof secret as a number; `sumIn`, the sum the slice takes in, and `blindIn` and `blindOut`, the blinds that hide it and the one it passes on; for each slot, its label hash, its leaf (number, next, reports) and its path |
| Public, in this order | `before` and `after`, the hidden sums the slice takes in and passes on; `labels`, Poseidon of the slots' label hashes, 0 for a blank slot; `root`; `profileId`, the profile id as a number; `labelHash`; `madeFor`, made for |

1. `labels` is Poseidon of the slots' label hashes, in order: the slots walk the labels the reader
   names.
2. Each slot's profile id is `Poseidon(secret, its label hash)`, the person's own under that label,
   whether or not they use it; its number is its lowest 252 bits, split into bits one way only
   (`Num2Bits_strict`).
3. The slot's leaf is in the tree under `root`, by a path of exactly 20 steps (zk-kit's
   `binary-merkle-root` 2.0.0), so it is a line the index wrote: no node inside the tree passes for
   a leaf.
4. The leaf answers for that number: its number at or below it, its `next` above.
5. The slot counts the line's reports when the leaf's number is its own and the slot is not blank,
   and 0 otherwise. So a listed profile cannot pass as unlisted, and no slot counts another line.
6. `before` is `Poseidon(sumIn, blindIn)`, and `after` is `Poseidon(sumIn + the slots' counts,
   blindOut)`: the slice adds its own counts, and nothing else, to the sum it takes in.
7. `profileId` is `Poseidon(secret, labelHash)`, as keys/ makes a profile id
   ([keys](../keys/README.md#the-profile-id)).
8. `madeFor` is squared, in a constraint of its own: nothing else takes it, and this ties the proof
   to that one number.

- **Slices.** The signing's labels, in order, four a proof, the last filled with blanks: each
  proof is a slice. A blank slot's label hash is 0, which no text hashes to, and it counts 0.
- **Hidden sums.** A slice shows no total of its own. It takes in a hidden sum,
  `Poseidon(sum, blind)`, and passes on another with its own counts added: the first slice takes in
  `Poseidon(0, 0)`, each next one what the one before passed on, and the last passes on
  `Poseidon(total, 0)`. Nobody can find two inputs with one Poseidon hash, so the slices add up to
  the total, each counted once, from 0. A blind is a random number, fresh for each proof and never
  worked out from the seed: two proofs by one person, on one signing in two of their folders or on
  two signings, share no hidden number. The circuit does not check where a blind comes from: a weak
  one shows only its maker's own sums.
- **Made for** is verifiers' `madeForOf` of the folder, the form for a proof kept in a folder
  ([verifiers](../verifiers/README.md#the-verification-proof)).
- **Where it is kept:** an entry in the profile's folder at `proof/reports/<index key>`, one for each
  index key:

  ```
  { "signing": <bytes>, "version": "1", "total": <n>,
    "slices": [{ "hiddenSum": <decimal>, "proof": <256 bytes> }, …, { "proof": <256 bytes> }] }
  ```

  Each slice but the last states the hidden sum it passes on; the last passes on
  `Poseidon(total, 0)`, which the reader works out. It carries its signing, so anyone checks it
  without the index, and an old one still shows what it showed. `version` names the circuit and
  setup it was made with (`REPORTS_VERSION`). The proof speaks of the list, its root and labels,
  not of one signing: it holds on any signing of that same list, a newer one by the same index key
  or one by another key, so when an index signs an unchanged list again, the entry takes the new
  signing and nobody proves again.
- **A reader** takes the folder id from where it read the entry, the label from that folder's
  profile entry, the profile id from a verification proof, the index key from the path, and the
  rest from the body, and works out every public number itself (`checkReportsProof`). It gets
  `{ key, total, labels, time, days }` when every slice holds, in order, for that signing, and the
  hidden sums run from 0 to the total; `{ unknownVersion }` for a version it does not know; and
  `null` for anything else, a copy in another folder, a proof for another profile id, and a
  profile whose label the signing does not name included.
- **The profile id comes from a verification proof** that holds in the same folder, under a
  verifier key the reader trusts ([verifiers](../verifiers/README.md#the-verification-proof)), and
  the check takes it as an input it needs. Whoever holds a proof secret can make a reports proof for
  any folder, from a seed with nothing against it: the verification proof is what ties the profile
  id to the person. So the entry carries no profile id of its own.
- **Shown only on a profile whose label the signing names**, so that profile's own reports are in
  the total: `reportsProof` refuses any other, and a reader answers `null`.
- `reportsProof` refuses a trust list before proving anything.

### The trust proof

It proves, showing neither the proof secret nor which profile the numbers come from: *the profile
my proof secret gives under that label holds these numbers on this list; this profile id is the one
it gives under this label, another one; and I made this for this folder*.

[`proof/trust/trust.circom`](proof/trust/trust.circom), `Trust(3, 20)`:

| | Signals |
|---|---|
| Private | `secret`; the line's `next`; its path |
| Public, in this order | `numbers`, the three; `fromHash`, the hash of the label they come from; `root`; `profileId`; `labelHash`; `madeFor` |

1. The profile the numbers come from is `Poseidon(secret, fromHash)`, and its number its lowest 252
   bits, split as in the reports proof.
2. Its leaf, `Poseidon(number, next, numbers…)`, is in the tree under `root` by a path of exactly 20
   steps: its own line, the numbers as the index wrote them.
3. `fromHash` and `labelHash` differ: the numbers land on another profile than their own.
4. `profileId` is `Poseidon(secret, labelHash)`.
5. `madeFor` is squared, as in the reports proof.

- **Where it is kept:** an entry in the profile's folder at `proof/trust/<index key>`:

  ```
  { "signing": <bytes>, "version": "1", "from": <label>,
    "numbers": [<n>, <n>, <n>], "proof": <256 bytes> }
  ```

  As a reports proof does, it speaks of the list, its root, not of one signing: it holds on any
  signing of that same list, by the same index key or another, so the entry takes a newer one
  without a new proof.

- **A reader** works as for a reports proof (`checkTrustProof`), the profile id from a verification
  proof included, and gets `{ key, from, numbers, time, days }`, `{ unknownVersion }` or `null`.
- **The numbers are shown exactly** as the list holds them beside profile ids, for anyone to read.
  Where few profile ids hold them, the proof names the profile they come from (Limits).
- `trustProof` refuses a reports list, `from` the same as the label, and a profile the list does
  not hold, before proving anything.

### The setups

As verifiers' ([verifiers](../verifiers/README.md#the-setups)), on the same phase 1: one
contribution each, made by one party with `proof/setup.sh <name>`. Committed in
`proof/<name>/setup/`: the proving key, the witness generator, the proof check key
(`verification-key.json`, and the same in `src/<name>-key.ts`), and `setup.json`
([reports](proof/reports/setup/setup.json), [trust](proof/trust/setup/setup.json)). `npm run
compile` checks each compiled circuit against its `setup.json`.

### What one proof costs

Measured in Node 22.23 on a 4-core Intel Xeon at 2.10 GHz with `npm run measure`, each the median
of five after the first in a process; the slower steps, of two after the first. With Node's
`Buffer` taken away, as a browser runs them, each takes about as long. No phone was measured: the
one-thread numbers are the nearest.

| | The reports proof, one slice of 4 labels | The trust proof |
|---|---|---|
| Constraints | 26,562 | 6,178 |
| The proving key, downloaded once | 15.8 MB | 3.9 MB |
| The witness generator, downloaded once | 3.0 MB | 2.5 MB |
| Making it, on all cores | about 2.0 s | about 0.7 s |
| Making it once in a new process, its start included: all cores, one thread | 3.3 s, 7.1 s | 2.4 s, 3.5 s |
| Memory at its most, proving once: all cores, one thread | about 399 MB, 237 MB | about 319 MB, 225 MB |
| Checking it | about 18 ms | about 17 ms |
| What it carries | an entry body of about 780 bytes | an entry body of about 700 bytes |

For 24 labels, a reports proof is six slices: about 11.7 s to make on all cores, about 80 ms to
check, and an entry body of about 3.5 KB.

| A reports list | 10,000 lines | 100,000 lines |
|---|---|---|
| Its size, 36 bytes a line | 0.36 MB | 3.6 MB |
| The index writes it | about 4.2 s | about 40 s |
| An app takes it in | about 4.1 s | about 42 s |

A trust list's line is 44 bytes: 100,000 lines are 4.4 MB, and take about 64 s to take in. Nearly
all of it is Poseidon in JavaScript (`poseidon-lite`), about 0.2 ms a hash, two hashes a line.

## Use it

```ts
import { mainKey, newSeed, profileId } from '@foundationforest/keys'
import { checkReportsProof, checkTrustProof, indexKey, listBytes, readList, reportsProof, trustProof } from '@foundationforest/indexes'
import { base58 } from '@scure/base'

const setup = (p: string) => ({ wasm: `proof/${p}/setup/${p}.wasm`, zkey: `proof/${p}/setup/${p}.zkey` }) // from indexes/

// The index: its key, from its own 32 random bytes.
const index = indexKey(crypto.getRandomValues(new Uint8Array(32)))

// A person, with reports on two of their profiles, and numbers on their People profile.
const seed = newSeed()
const label = 'tutoring/tutor'
const time = Date.now()
const reportsLines = [
  { profileId: await profileId(seed, label), numbers: [2] },
  { profileId: await profileId(seed, 'rooms/host'), numbers: [1] },
]
const trustLines = [{ profileId: await profileId(seed, 'people'), numbers: [80, 3, 12] }]

// What the index serves at GET /v1/reports and GET /v1/trust.
const served = {
  reports: listBytes(index, { kind: 'reports', lines: reportsLines, time, days: 30, labels: ['people', label, 'rooms/host'] }),
  trust: listBytes(index, { kind: 'trust', lines: trustLines, time, days: 30 }),
}

// The app takes each list in whole, and checks it with the index key.
const reports = readList(served.reports, index.key)
const trust = readList(served.trust, index.key)

// The device proves, for one profile, and keeps each proof in that profile's folder at `path`.
const r = await reportsProof({ seed, list: reports, label, artifacts: setup('reports') })
const t = await trustProof({ seed, list: trust, from: 'people', label, artifacts: setup('trust') })

// A reader takes the folder id from where it read the entry, the label from the folder's profile
// entry, and the profile id from a verification proof it trusts in that folder (verifiers'
// checkVerificationProof); here, the one the seed gives.
const shown = { folder: base58.encode((await mainKey(seed, label)).publicKey), label, profileId: await profileId(seed, label) }
console.log(await checkReportsProof({ ...r, ...shown })) // { key: index.key, total: 3, labels, time, days: 30 }
console.log(await checkTrustProof({ ...t, ...shown })) // { key: index.key, from: 'people', numbers: [80, 3, 12], time, days: 30 }
```

The proofs and their checks are async; writing and taking in a list are not.

An app that only writes or takes in a list imports those functions from `@foundationforest/indexes`
like any other, and loads no proving library: snarkjs, about 570 KB, loads only when a proof is
made or checked, and the package is marked free of side effects, so a bundler leaves out what an
app does not use.

## Run it

```
npm ci && npm run build   # at the root: every package
cd indexes
npm run fetch             # downloads nothing: checks both setups' committed files by their hashes
npm run compile           # needs circom 2.2.3: are these the circuits the setups were made for?
npm run check             # type-check
npm test                  # Node 22.18 or later
npm run measure           # the numbers under What one proof costs
```

`test/` makes and checks real proofs for keys/'s test person, in folders as hosts/ writes them;
tries every way each must fail, through the library and at the circuit; checks the key, the
signings, the served bytes and the roots against `test/vectors.json`, recomputed with noble and
poseidon-lite directly; runs with no `Buffer`; and runs the example.

## Promises

Each holds while the setup holds: one party made it, and whoever kept its secret could make a false
proof (Limits).

- A reports proof counts, for every label its signing names, each once, the line the list holds
  for the profile id the prover's proof secret gives under it, 0 where none, and nothing else.
- A trust proof copies an index's numbers only from the prover's own profile under the label it
  names, and holds only on another of their profiles.
- Each holds only in the folder it was made for, and only on a list the index key its path names
  has signed.
- Each shows only what it states: the total, or the numbers and the label they come from; the
  labels; the profile it is shown on. Never the proof secret, nor which profile ids it counted or
  copied from, though the numbers themselves can point at them where few profiles share them
  (Limits).
- Any reader checks them without asking the index, and any app makes them for any index that serves
  its lists as here: the list's bytes, the signing and the check are fixed here.

## Limits

- Each setup was made by one party, the Forest Foundation, which ran `proof/setup.sh` and so could
  make a false proof for that circuit.
- Few profiles protect less. A trust proof shows its three numbers exactly as the public list holds
  them, so where few profile ids share them it names the profile they come from, and ties it to the
  one it is shown on; a reports total does the same, more weakly. Comparing a person's proofs on two
  signings, with what changed in the lists between them, can point at another of their profiles.
  The circuit cannot round: an index that wants its proofs to hide people writes coarse numbers.
- The whole list is downloaded and built on the device, and both grow with the list: 100,000
  lines are 3.6 MB and took about 42 s on the machine measured (What one proof costs).
- A list holds about a million lines, 2^20 - 1: more needs a deeper tree, and a new version.
- A signing's time is the index's word, and an old proof still holds, showing its time: a reader
  compares `time + days × 86,400,000`, all in milliseconds, with its own clock.
- A reports proof grows with the labels, one proof for every four of them, so making one takes
  longer as markets are added: 24 labels are six proofs, about 11.7 s on four cores.
- A profile with no verification proof shows no profile id, so an index cannot list it: reports
  about its folder cannot be added to a person's total. An index may still show them on that folder.
- Only the labels the signing names are counted: reports under any other are in no total made on it.
- A person verified on two seeds has two totals: a proof adds up one seed's profiles
  ([verifiers](../verifiers/README.md#limits)).
- A list is only as true as its index. The circuit trusts the index for a list built as here, and
  an index gains nothing by building one otherwise that it does not already have by writing the
  numbers.
- An index that signs each download apart could tie a download to the folders that show its
  signing, and anyone could tie together one person's folders that share it. It would show: folders
  would carry signings nobody else has.
- A leaked index key signs any list, and a signing carries nothing to tell one made before the leak
  from one made after.
- Not post-quantum: BN254 and Ed25519 fall to a quantum computer, whose owner could then sign as any
  index key and make false proofs.
- It trusts its pieces, used unchanged: circom, circomlib, zk-kit's `binary-merkle-root`, snarkjs,
  `poseidon-lite`, `@noble/curves` and `@scure/base`.
- Tested in Node only, though written to run in a browser too; no phone was measured.
- Not audited.

## FAQ

**Can I shed my reports by starting a new profile?**
Not under a label the signing names: each slot is the profile your proof secret gives under its
label, whether or not you use it, so the reports on your old profile are counted. A new seed takes
a new verification, which is each verifier's choice.

**Why four labels a proof?**
It was measured against eight, on the machine under What one proof costs, each made once on one
thread, as a phone might, the process's start left out: four takes 26,562 constraints, a 15.8 MB
proving key, about 6.0 s and 237 MB at its most; eight takes 52,211 constraints, a 30.9 MB proving
key, about 10.9 s and 323 MB.
Four stays close to verifiers' facts proof (22,917 constraints, a 14.0 MB key), and 24 labels take
about as long either way, in six proofs or three.

**What happens when an index adds labels?**
Its next signing names them, and a proof made on it walks them all. A proof made on an older
signing still holds, on the labels that signing named, and shows its time: a reader that wants the
new labels counted asks for a proof on a newer signing.

**Why can't a trust proof round the numbers?**
What a rounded number means is the index's, as the numbers are. An index that wants rounding
writes rounded numbers, and every proof shows them as written.

**Why does a signing name its labels as texts?**
A reader needs nothing else to work out every public number: no list fetched from outside the
signing, and no rule for where one comes from.
