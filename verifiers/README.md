# verifiers

Part of [Forest's standard](../README.md).

## In short

- **What:** What a verifier signs, and what you can prove with it. A verifier checks something about you, most often that you are one real person, and signs it. From that signature your device makes two proofs: one shows that a checked person is behind a profile, the other shows one reader facts you choose, such as your name.
- **Why it is a shared rule:** Trust between strangers needs real people who cannot start over. But a profile that showed who you are would leave you no privacy, and a check that lived on the verifier's server would tie you to that verifier. A proof made on your own device solves both: it says a checked person is behind this profile, and which verifier checked them, and nothing about who, any index can check it, and it is yours to carry.
- **Makes impossible:** Learning from a verification proof who you are, or which other profiles are yours; a facts proof shows only the facts you choose. A proof does show which verifier's key signed it: that is how an index tells one verifier, or one kind of check, from another. A verifier learning anything your seed makes beyond one number. Making a proof without the secret only your seed makes, while the one-time setup holds. ([Promises](#promises))
- **Leaves open:** whom a verifier checks, how, what it charges and what it keeps. And how much a verifier's word is worth: every proof shows which verifier signed it, and each index decides how much that verifier counts.
- **Stops:** A verifier can sign for people who do not exist, or for one person on two seeds, and nobody sees it happen. Each index decides how much it trusts each verifier. The proofs rest on a one-time setup made by one party, the Forest Foundation, which could fake a proof. Not audited. ([Limits](#limits))
- **Try it:** build at the root, then `cd verifiers && npm run fetch && npm run compile && npm test`. Compiling needs circom 2.2.3.
- **One that follows it:** [services/verifier](https://github.com/foundationforest/services/tree/main/verifier).

## What it is

What a verifier signs, and what a person proves with it. A verifier checks something about a
person, most often that they are one real person, then signs with its verifier key their number at
that verifier (made from their seed for that verifier alone) and the facts it found. The person
keeps that signature, the verifier's signature, to themselves. From it, their device makes two
proofs, each naming the profile's folder: a verification proof, which shows that a verifier signed
for the seed behind the profile, kept in its folder for anyone or made for one reader; and a facts
proof, which shows one reader some of those facts. Neither says who the person is or which other
profiles are theirs. This README is the standard; the library in `src/` follows it, and
`test/vectors.json` pins its answers.

## How it works

| | What it is | Kept where | Who reads it |
|---|---|---|---|
| **Verifier key** | The key a verifier signs with | Published by the verifier | Anyone |
| **Number at a verifier** | A number made from the person's seed and one verifier's name ([keys](../keys/README.md#the-recipe)): the same each time, and saying nothing of their number at any other | Sent once to that verifier | That verifier |
| **Verifier's signature** | The verifier's signature for that number and a facts number, which stands for a list of the person's facts kept beside it | Anywhere; the main way is a [locked entry](../hosts/README.md#locked-entries) in the person's [Profiles folder](../keys/README.md#the-recipe) | The person's own keys |
| **Verification proof** | A verifier with this key signed for the seed behind this profile id, made for this folder | The folder; or, made for one reader, anywhere, the main way a message's body | Anyone who reads the folder; or that reader |
| **Facts proof** | These facts are in what a verifier signed for the seed behind this profile id, made for you now, from this folder | Anywhere; the main way is a message's body | The reader it is made for |

Anyone with a verifier key can sign for people, and whoever does is a verifier. From one signature,
the person's device makes as many proofs as they want, and only it can: each takes the proof secret
([keys](../keys/README.md#the-recipe)).

### Numbers and spellings

- **`BN254_R`** (keys/) is BN254's scalar order. A proof works with numbers below it: Poseidon,
  circomlib's hash that is cheap inside a proof, takes them, and they are the coordinates of Baby
  Jubjub, circomlib's curve.
- **A text's hash** is keys/'s `textHash` of it, read big-endian as a number: the name hash, of
  `forest/verifier/<name>`; the label hash, of `forest/profile/<label>`
  ([keys](../keys/README.md#the-recipe)); and a fact's name and value.
- **In JSON**, a number is decimal text with no leading zeros, below `BN254_R`; bytes are base64url
  without padding; a time is whole milliseconds since 1970. A reader refuses any field of the
  standard's in any other spelling.
- **A proof** is a Groth16 proof's three points whole, 256 bytes: eight 32-byte big-endian numbers
  in the order Ethereum's and Solana's BN254 precompiles read, each G2 pair's imaginary part first.
  A coordinate at or above BN254's base field (`BN254_P`) is refused: snarkjs would read it as the
  same point in other bytes.

### The verifier key

EdDSA-Poseidon on Baby Jubjub: the kind of signature circomlib's `EdDSAPoseidonVerifier` checks
inside a proof, cheaply.

- **Its secret** is a scalar. How a verifier makes it is its own: a check takes any key in the
  prime-order subgroup but the identity. The library takes a scalar from 1 to 2^250 - 1
  (`signNumber`), below l, Baby Jubjub's prime subgroup order, so it needs no reduction.
  `verifierKey` takes 32 bytes, random or derived from the verifier's own secret, and uses their
  lowest 250 bits, read big-endian; it throws where they are 0.
- **The key** is A, the scalar times Base8, circomlib's generator of the prime-order subgroup,
  packed in 32 bytes as circomlib and zk-kit pack a point: y little-endian, the top bit set when x
  is above (`BN254_R` - 1) / 2. It is written as 64 lowercase hex characters.
- **A reader refuses** a key that names a point off the curve, outside the prime-order subgroup, or
  the identity.
- **It signs a number** below `BN254_R`, with a nonce r: `R8 = r·Base8`,
  `hm = Poseidon(R8x, R8y, Ax, Ay, the number)` and `S = r + 8·hm·scalar mod l`, so that
  `S·Base8 = R8 + 8·hm·A`, the equation zk-kit and circomlib check. How a verifier makes r is its
  own, and a check takes any. The library's is the SHA-512 of the scalar and the number, each 32
  bytes little-endian, read little-endian, mod l, so from it the same number gets the same
  signature.
- **A signature** is 64 bytes, as zk-kit packs it: R8 packed as a key is, then S in 32 bytes
  little-endian, below l; 86 characters in base64url.

### The facts list

A verifier signs a person's facts as one number, the facts number, made from a list of them. It can
sign any other number below `BN254_R` instead, and then no fact can be shown.

- **A fact** is a name, a value and a salt. The name and the value are text, taken as their hashes.
  The salt is a number below `BN254_R` that nobody else can predict, so the facts number says
  nothing to someone who can guess the rest of the list: a verifier draws it, as `newFact` does, or
  derives it.
- **A leaf** is `Poseidon(name, value, salt)`. The list's leaves, in order, then 0s, fill the 256
  leaves of a tree of depth 8, each node `Poseidon(left, right)`; its root is the facts number
  (`factsNumber`). A list holds up to 256 facts.
- **The list sits beside the signature** as `factList`. It is not signed; its root is.
- Each verifier names its own facts; the standard has no list of names and reads no fact's meaning.

### The verifier's signature

- **The number at a verifier** is `Poseidon(proof secret, name hash)` (keys/'s `verifierNumber`).
- **What it signs** is `Poseidon(name hash, number, facts number)` (`signPerson`). It hashes these
  itself, its name hash first, and never signs a raw number handed to it, so nothing it signs for
  another purpose passes as one of these.
- **Its JSON** is the one form it is kept in:

  ```
  { "key": <verifier key>, "name": <text>, "number": <decimal text>, "facts": <decimal text>,
    "signature": <64 bytes>, "factList"?: [{ "name", "value", "salt": <decimal text> }] }
  ```

  `readSignature` refuses a `factList` that does not make `facts`; `checkSignature` also checks the
  key signed. Other fields pass through unchanged; kept in a folder, they must be what an entry
  body takes ([hosts](../hosts/README.md#entries)).
- **Where it is kept:** anywhere the person chooses; the main way is a locked entry in their
  Profiles folder at `signature/<16 random bytes in hex>` (`signaturePath`). It is locked because
  its number is the same for all of a person's profiles; its path is random so that it names no
  verifier, and two devices never write to the same one.

### The verification proof

It proves, showing neither the proof secret nor the signature: *a verifier with this key signed,
under this name, for the number my proof secret gives at that name; this profile id is the one my
proof secret gives for this label; and I made this for this folder*, or *for this folder, this
reader and this time*.

[`proof/verification/verification.circom`](proof/verification/verification.circom):

| | Signals |
|---|---|
| Private | `secret`, the proof secret as a number; the signed `facts`; the signature, `R8x`, `R8y`, `S` |
| Public, in this order | `proofNumber`, the circuits' name for the profile id as a number; `labelHash`; `keyX`, `keyY`, the verifier key's point; `nameHash`; `madeFor`, made for |

1. The number is `Poseidon(secret, nameHash)`.
2. circomlib's `EdDSAPoseidonVerifier`, unchanged, checks that the key signed
   `Poseidon(nameHash, number, facts)`.
3. `proofNumber` is `Poseidon(secret, labelHash)`, as keys/ makes a profile id
   ([keys](../keys/README.md#the-profile-id)).
4. `madeFor` is squared, in a constraint of its own: nothing else takes it, and this ties the proof
   to that one number.

- The label hash is public, though the profile id already fixes it, so that the proof's public
  numbers name their label on their own.
- **Made for** is one number (`madeForOf`): the text's hash, by `textHash`, of the canonical JSON
  (RFC 8785) of `{ "folder" }`, for a proof kept in that folder, or of
  `{ "folder", "time", "to" }`, for one made for one reader at one time. `folder` is the folder id
  the seed gives for the label
  ([keys](../keys/README.md#the-main-key)); the library names no other. `to` is any text the reader
  knows as itself; the main way is the reader's folder id. One number holds all three: a reader
  works out every public number itself, so more would show it nothing more, and a folder id, 32
  bytes, is too long for one and would be hashed anyway. The two shapes are never the same text, so
  neither kind passes for the other.
- **Where it is kept:** an entry in the profile's folder at `proof/verification/<key>`, one for each
  verifier key, made for that folder:

  ```
  { "name": <the verifier's name>, "profileId": <profile id>, "version": "2", "proof": <256 bytes> }
  ```

  `version` names the circuit and setup it was made with (`VERIFICATION_VERSION`); it is not one of
  the public numbers, since it picks which proof check key to use.
- **A reader** takes the folder id from where it read the entry, the label from that folder's
  profile entry, the key from the path, and the name and the profile id from the body, and works out
  the hashes and made for itself (`checkVerificationProof`). It gets `{ key, name, profileId }` when
  the proof holds; `{ unknownVersion }` for a version it does not know, so an app can say "update"
  and not "false"; and `null` for anything else, a copy in another folder included. A profile is
  verified, for a reader, when an entry under `proof/verification/` holds for a key that reader
  trusts. What is verified is a profile id, not a folder (Limits).
- **Made for one reader at one time** (`verificationProofFor`), it travels as a facts proof does;
  the main way is as a message's body. A person sends one, instead of keeping one in the folder, when
  they want that reader alone to see that a verifier signed for them: an entry in the folder shows it
  to anyone who reads the folder.

  ```
  { "verificationProof": { "key", "name", "profileId", "version": "2", "time", "to",
    "proof": <256 bytes> } }
  ```

  `checkVerificationProofFor` takes the body, the folder it came from (the main way, the message's
  sender), that folder's label, whom the reader knows itself as, and `oldest`, the oldest time it
  accepts. When the proof holds, it gives back `{ key, name, profileId, version, time, to, proof }`
  as the body has them; otherwise `{ unknownVersion }` or `null`, as `checkVerificationProof` does.
  Shown to another reader, from another folder, or older than `oldest`, it fails; a time ahead
  passes (Limits). Either check skips a field of the body it does not know, and does not give it
  back.
- `verificationProof` and `verificationProofFor` refuse a signature for another proof secret or
  name, and one its key did not sign, before proving anything.

### The facts proof

[`proof/facts/facts.circom`](proof/facts/facts.circom), `Facts(8, 8)`: eight slots, each a fact the
person chooses to show from a facts list. It proves, showing neither the proof secret, the
signature nor any fact it does not show, what a verification proof made for one reader at one time
proves, and: *these facts are in what that verifier signed*.

| | Signals |
|---|---|
| Private | the verification proof's; for each slot, its fact's salt and its path's position and siblings |
| Public, in this order | the verification proof's six, with `madeFor` for one reader at one time; `shown`, each slot's name and value, as their hashes, 0 and 0 when blank; `match`, the match number |

1. The verification proof's first three steps, unchanged.
2. A slot whose name is 0 is blank, and its value must be 0 too.
3. Every other slot's leaf, `Poseidon(name, value, salt)`, is in the tree whose root is `facts`, by
   a path of exactly 8 steps (zk-kit's `binary-merkle-root` 2.0.0, its length fixed at 8), so no
   node inside the tree passes for a leaf. Every slot is checked against the one `facts`, so the
   facts in one proof come from one signature.
4. `match` is `Poseidon(secret, labelHash, facts, madeFor)`, which also ties `madeFor` to the proof.

- **The match number** is the same for every proof made from one signature, on one profile, for
  one made for, and different for any other. A proof shows up to eight facts; more go in several
  proofs made for one reader at one time, whose match numbers show they come from one signature.
  The proof secret is in it so that only the person can work it out: the verifier knows every facts
  number it signed, and could otherwise match any proof to the person. The label hash is in it so
  that two profiles never share one.
- **How it travels:** any way; the main way is as a message's body:

  ```
  { "factsProof": { "key", "name", "profileId", "version": "1", "time", "to",
    "shown": [{ "name", "value" }], "match": <decimal text>, "proof": <256 bytes> } }
  ```

  It carries its profile id but no folder or label: the reader takes the folder from the message
  that carried it, and the label from that folder's profile entry. A field the reader does not know
  is skipped, inside a shown fact too, and is not given back.
- `factsProof` refuses what `verificationProof` refuses, and also a signature with no facts list,
  more than eight facts, and a fact the list does not hold, before proving anything.
  `checkFactsProof` takes what `checkVerificationProofFor` takes, and answers as it does; when the
  proof holds, it gives back `{ key, name, profileId, version, time, to, shown, match, proof }`,
  each shown fact as `{ name, value }`.
- Eight slots and 256 facts are this circuit's; others are a new circuit and a new setup.

### The setups

A Groth16 proof needs a setup, made once for its circuit (Limits). Each proof has its own, in
`proof/<name>/setup/`.

- **Phase 1** is public: PSE's Perpetual Powers of Tau, `ppot_0080_16.ptau`, pinned by SHA-256,
  the same file for both proofs.
- **Phase 2** is one contribution, made once by one party with `proof/setup.sh <name>`; a public
  setup ceremony is planned once the circuits stop changing.
- **Committed:** the proving key, the witness generator (the program that works out a proof's
  private numbers), the proof check key
  (`verification-key.json`, and the same in `src/<name>-key.ts`), and `setup.json`
  ([verification](proof/verification/setup/setup.json), [facts](proof/facts/setup/setup.json)),
  which records the toolchain, phase 1, the contribution's hash, and every file's size and SHA-256.
- circom gives the same bytes every time, so `npm run compile` checks each compiled circuit against
  its `setup.json`: even a line added to a comment fails, as a change means a new setup and version.

### What it costs

Measured in Node 22.23 on a 4-core Intel Xeon at 2.10 GHz with `npm run measure`, each the median
of five after the first in a process, which takes up to 0.4 s more for a proof. With Node's `Buffer`
taken away, as a browser runs them, the proofs take the same time and the steps outside them up to
a third more. No phone was measured.

| | The verification proof | The facts proof, 8 slots at depth 8 |
|---|---|---|
| Constraints | 4,949 | 22,917 |
| The proving key, downloaded once | 3.1 MB | 14.0 MB |
| The witness generator, downloaded once | 3.0 MB | 3.7 MB |
| Making it | about 0.6 s | about 2.0 s, the list's tree included |
| Memory at its most, proving once | about 310 MB | about 390 MB |
| Checking it | about 16 ms | about 13 ms |
| What it carries | an entry body of about 460 bytes | a message body of about 960 bytes, with eight short facts |

Made for one reader, the verification proof takes as long to make and to check, and its message body
is about 590 bytes. On the verifier's side, with 256 facts: signing for a person takes about 0.27 s,
and checking that signature about 100 ms; most of each is the list's tree.

## Use it

```ts
import { mainKey, newSeed, verifierNumber } from '@foundationforest/keys'
import { checkFactsProof, checkSignature, checkVerificationProof, checkVerificationProofFor, factsNumber, factsProof, newFact, signPerson, verificationProof, verificationProofFor, verifierKey } from '@foundationforest/verifiers'
import { base58 } from '@scure/base'

const setup = (p: string) => ({ wasm: `proof/${p}/setup/${p}.wasm`, zkey: `proof/${p}/setup/${p}.zkey` }) // from verifiers/

// The verifier: its key, from its own 32 random bytes, and the name it signs under.
const verifier = verifierKey(crypto.getRandomValues(new Uint8Array(32)))
const name = 'verifier.example'

// The person's device sends its number at that name, once.
const seed = newSeed()
const number = await verifierNumber(seed, name)

// The verifier signs for it, with a facts list beside it; the names are its own.
const factList = [newFact('member since', '2026'), newFact('city', 'Lima')]
const signature = signPerson(verifier, { name, number, facts: factsNumber(factList), factList })
console.log(checkSignature(signature)) // true

// The device proves, for one profile, and keeps the proof in that profile's folder at `path`.
const label = 'tutoring/tutor'
const { path, body } = await verificationProof({ seed, signature, label, artifacts: setup('verification') })

// A reader takes the folder id from where it read the entry, and the label from the folder's profile entry.
const shown = { folder: base58.encode((await mainKey(seed, label)).publicKey), label }
console.log(await checkVerificationProof({ path, body, ...shown })) // { key: verifier.key, name, profileId }

// The same, made for one reader, now; and one fact, made for them too.
const time = Date.now()
const now = await verificationProofFor({ seed, signature, label, time, to: 'the reader', artifacts: setup('verification') })
// The check refuses one older than a minute; the reader, one dated ahead of its own clock (Limits).
const got = await checkVerificationProofFor({ body: now, ...shown, to: 'the reader', oldest: time - 60_000 })
console.log(got && 'time' in got && got.time <= Date.now() ? got : null) // now.verificationProof
const facts = await factsProof({ seed, signature, label, show: [{ name: 'city', value: 'Lima' }], time, to: 'the reader', artifacts: setup('facts') })
console.log(await checkFactsProof({ body: facts, ...shown, to: 'the reader', oldest: time - 60_000 })) // facts.factsProof
```

The proofs are async; signing and checking a signature are not.

An app that only signs or checks a signature imports those functions from
`@foundationforest/verifiers` like any other, and loads no proving library: snarkjs, about 570 KB,
loads only when a proof is made or checked, and the package is marked free of side effects, so a
bundler leaves out what an app does not use. `pointOf` gives the point a verifier key names, and
throws for anything that is not one key's only spelling.

## Run it

```
npm ci && npm run build   # at the root: every package
cd verifiers
npm run fetch             # downloads nothing: checks both setups' committed files by their hashes
npm run compile           # needs circom 2.2.3: are these the circuits the setups were made for?
npm run check             # type-check
npm test                  # Node 22.18 or later
npm run measure           # the numbers under What it costs
```

`test/` makes and checks real proofs for keys/'s test person, in folders as hosts/ writes them;
tries every way each must fail, through the library and at the circuit; checks the key and its
signatures against zk-kit's and `test/vectors.json`; runs with no `Buffer`; and runs the example.

## Promises

Each holds while the setup holds: one party made it, and whoever kept its secret could make a false
proof (Limits).

- A verification proof holds only when that key signed, under that name, for the number the
  prover's proof secret gives at that name, only for that profile id, and only for the folder it
  names.
- It shows its profile id, which key and name signed, and what it was made for, and nothing else:
  not the number, the signature, the facts, or the person's other profiles.
- A facts proof shows only facts that verifier signed, and holds only from the folder, and for the
  reader and the time, it was made for. The time is the maker's word (Limits).
- A verifier learns one number per seed and nothing else made from the seed.
- Nothing in these proofs links two of a person's profiles, beyond the facts the person chooses to
  show.

## Limits

- Each setup was made by one party, the Forest Foundation, which ran `proof/setup.sh` and so could
  make a false proof for that circuit.
- A verifier's name beside a proof is a claim; the key is the fact. Anyone can write any name.
- A proof cannot show that the folder it names is its seed's own: whoever holds the proof secret
  can name any folder, so a profile id can show in several folders, and a folder several profile ids.
- A verifier can sign for people who do not exist, or for one person twice, on two seeds.
- A verifier knows every fact it signed.
- A leaked verifier key signs for anyone, and a verification proof carries no date to tell one made
  before the leak from one made after.
- A shown fact stays shown: the reader can keep it and pass the proof on, though the proof still
  names the reader it was made for.
- The time in made for is the maker's own word, and may be ahead: a check refuses only one older
  than `oldest`, so a reader that cares compares the time it gets back with its own clock (Use it).
- A person who loses the facts list beside a signature can no longer show its facts, though the
  verification proof still holds.
- A verifier that signs few people narrows whose profile a proof is: a proof under its key says the
  person is one of them.
- Not post-quantum: BN254 and Baby Jubjub fall to a quantum computer, whose owner could then sign as
  any verifier key and make false proofs.
- It trusts its pieces, used unchanged: circom, circomlib, zk-kit's `binary-merkle-root`, snarkjs,
  `poseidon-lite`, `@noble/curves`, `@noble/hashes` and `@scure/base`.
- Tested in Node only, though written to run in a browser too.
- Not audited.

## FAQ

**What if I lose my seed?**
You can make no new proof: each takes the proof secret, which only the seed gives. Whether a
verifier signs for a new seed is that verifier's choice.

**Can I show I'm over 18 without showing my birth date?**
Not with the facts proof: it shows each fact whole. A verifier can sign an "over 18" fact of its
own, which a facts proof shows like any other. A proof about a fact without showing it would be a
circuit of its own.

**Why are these proofs checked off chain?**
Nothing on chain needs them, and a program that cannot change could not take a better circuit.
Whoever is shown a proof checks it.

**What happens to today's proofs after the public setup ceremony?**
They keep checking as they do. The ceremony's setups come with a new version, beside the old: apps
make new proofs with it, a reader that knows only the old gets `{ unknownVersion }` for them and can
tell the person to update, and each reader, when it chooses, stops counting the old.
