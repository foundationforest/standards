# verifiers

Part of [Forest's standard](../README.md).

## What it is

What a verifier signs, and what a person proves with it. A verifier checks something about a
person, most often that they are one real person, then signs with its verifier key their number at
that verifier (made from their seed for that verifier alone) and the facts it found. The person
keeps that signature, the verifier's signature, to themselves. From it, their device makes two
proofs: a verification proof, which a profile keeps in its folder to show anyone that a verifier
signed for the seed behind it; and a facts proof, which shows one reader some of those facts.
Neither says who the person is or which other profiles are theirs. This README is the standard; the
library in `src/` follows it, and `test/vectors.json` pins its answers.

## How it works

| | What it is | Kept where | Who reads it |
|---|---|---|---|
| **Verifier key** | The key a verifier signs with | Published by the verifier | Anyone |
| **Number at a verifier** | A number made from the person's seed and one verifier's name ([keys](../keys/README.md#the-recipe)): the same each time, and saying nothing of their number at any other | Sent once to that verifier | That verifier |
| **Verifier's signature** | The verifier's signature for that number and a facts number, which stands for a list of the person's facts kept beside it | Anywhere; the main way is a [locked entry](../hosts/README.md#locked-entries) in the person's [Profiles folder](../keys/README.md#the-recipe) | The person's own keys |
| **Verification proof** | A verifier with this key signed for the seed behind this profile | The profile's folder | Anyone who reads the folder |
| **Facts proof** | These facts are in what a verifier signed for the seed behind this profile, made for you now | Anywhere; the main way is a message's body | The reader it is made for |

Anyone with a verifier key can sign for people, and whoever does is a verifier. From one signature,
the person's device makes as many proofs as they want, and only it can: each takes the proof secret,
the only secret a proof ever takes, made from the seed ([keys](../keys/README.md#the-recipe)). The
main way, end to end:

```mermaid
flowchart LR
  N["Number at a verifier"] -->|"sent once"| V["Verifier"]
  V -->|"signs"| S["Verifier's signature,<br>facts list beside it"]
  S -->|"kept, locked, in"| P["The person's<br>Profiles folder"]
  S -->|"proves, for one profile"| VP["Verification proof"]
  S -->|"proves, for one reader"| FP["Facts proof"]
  VP -->|"an entry in"| F["That profile's folder:<br>anyone checks it"]
  FP -->|"sent in a message to"| R["That reader,<br>who checks it"]
```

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
- **A proof** is its three points whole, 256 bytes: eight 32-byte big-endian numbers in the order
  Ethereum's and Solana's BN254 precompiles read, each G2 pair's imaginary part first. A coordinate
  at or above BN254's base field (`BN254_P`) is refused: snarkjs would read it as the same point in
  other bytes.

### The verifier key

EdDSA-Poseidon on Baby Jubjub: the kind of signature circomlib's `EdDSAPoseidonVerifier` checks
inside a proof, cheaply.

- **Its secret** is 32 bytes, random or derived from the verifier's own secret; `verifierKey` makes
  the key from them. Its scalar is their lowest 250 bits, read big-endian, and is never 0; Baby
  Jubjub's prime subgroup order l is above 2^250, so it needs no reduction.
- **The key** is A, the scalar times Base8, circomlib's generator of the prime-order subgroup,
  packed in 32 bytes as circomlib and zk-kit pack a point: y little-endian, the top bit set when x
  is above (`BN254_R` - 1) / 2. It is written as 64 lowercase hex characters.
- **A reader refuses** a key that names a point off the curve, outside the prime-order subgroup, or
  the identity.
- **It signs a number** below `BN254_R`. Its nonce r is the SHA-512 of the scalar and the number,
  each 32 bytes little-endian, read little-endian, mod l, so the same number always gets the same
  signature; a check cannot tell, and takes a signature made with another r too. Then
  `R8 = r·Base8`, `hm = Poseidon(R8x, R8y, Ax, Ay, the number)` and `S = r + 8·hm·scalar mod l`, so
  that `S·Base8 = R8 + 8·hm·A`, the equation zk-kit and circomlib check.
- **A signature** is 64 bytes, as zk-kit packs it: R8 packed as a key is, then S in 32 bytes
  little-endian, below l; 86 characters in base64url.

### The facts list

A verifier signs a person's facts as one number, the facts number, made from a list of them. It can
sign any other number below `BN254_R` instead, and then no fact can be shown.

- **A fact** is a name, a value and a salt. The name and the value are text, taken as their hashes.
  The salt is a random number below `BN254_R`, which the verifier draws for each fact
  (`newFact`), so the facts number says nothing to someone who can guess the rest of the list.
- **A leaf** is `Poseidon(name, value, salt)`. The list's leaves, in order, then 0s, fill the 256
  leaves of a tree of depth 8, each node `Poseidon(left, right)`; its root is the facts number
  (`factsNumber`). A list holds up to 256 facts.
- **The list sits beside the signature** as `factList`. It is not signed; its root is.
- Each verifier names its own facts; the standard has no list of names and reads no fact's meaning.

### The verifier's signature

- **The number at a verifier** is `Poseidon(proof secret, name hash)` (keys/'s `verifierNumber`).
  The device sends it once: the verifier learns nothing else made from the seed, and sees the same
  number each time for that person.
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
under this name, for the number my proof secret gives at that name, and this profile id is the one
my proof secret gives for this label.*

[`proof/verification/verification.circom`](proof/verification/verification.circom):

| | Signals |
|---|---|
| Private | `secret`, the proof secret as a number; the signed `facts`; the signature, `R8x`, `R8y`, `S` |
| Public, in this order | `proofNumber`, the circuit's name for the profile id as a number; `labelHash`; `keyX`, `keyY`, the verifier key's point; `nameHash` |

1. The number is `Poseidon(secret, nameHash)`.
2. circomlib's `EdDSAPoseidonVerifier`, unchanged, checks that the key signed
   `Poseidon(nameHash, number, facts)`.
3. `proofNumber` is `Poseidon(secret, labelHash)`, as keys/ makes a profile id
   ([keys](../keys/README.md#the-profile-id)).

- The label hash is public, though the profile id already fixes it, so that the proof's public
  numbers name their label on their own.
- **Where it is kept:** an entry in the profile's folder at `proof/verification/<key>`, one for each
  verifier key:

  ```
  { "name": <the verifier's name>, "version": "1", "proof": <256 bytes> }
  ```

  `version` names the circuit and setup it was made with (`VERIFICATION_VERSION`); it is not one of
  the public numbers, since it picks which proof check key to use.
- **A reader** takes the profile id and the label from the folder's profile entry, the key from the
  path and the name from the body, and works out both hashes itself (`checkVerificationProof`). It
  gets `{ key, name }` when the proof holds; `{ unknownVersion }` for a version it does not know,
  so an app can say "update" and not "false"; and `null` for anything else. A profile is verified,
  for a reader, when an entry under `proof/verification/` holds for a key that reader trusts.
- `verificationProof` refuses a signature for another proof secret or name, and one its key did
  not sign, before proving anything.

### The facts proof

[`proof/facts/facts.circom`](proof/facts/facts.circom), `Facts(8, 8)`: eight slots, each a fact the
person chooses to show from a facts list. It proves, showing neither the proof secret, the
signature nor any fact it does not show, what the verification proof proves, and: *these facts are
in what that verifier signed, and I made this for this reader at this time.*

| | Signals |
|---|---|
| Private | the verification proof's; for each slot, its fact's salt and its path's position and siblings |
| Public, in this order | the verification proof's five; `madeFor`, whom and when it was made for; `shown`, each slot's name and value, as their hashes, 0 and 0 when blank; `match`, the match number |

1. The verification proof's three steps, unchanged.
2. A slot whose name is 0 is blank, and its value must be 0 too.
3. Every other slot's leaf, `Poseidon(name, value, salt)`, is in the tree whose root is `facts`, by
   a path of exactly 8 steps (zk-kit's `binary-merkle-root` 2.0.0, its length fixed at 8), so no
   node inside the tree passes for a leaf. Every slot is checked against the one `facts`, so the
   facts in one proof come from one signature.
4. `match` is `Poseidon(secret, labelHash, facts, madeFor)`.

- **Made for** is one number (`madeForOf`): the hash of the canonical JSON (RFC 8785) of
  `{ "time", "to" }`, where `to` is any text the reader knows as itself; the main way is the
  reader's folder id. A proof checked for another reader or another time fails.
- **The match number** is the same for every proof made from one signature, on one profile, for
  one made for, and different for any other. A proof shows up to eight facts; more go in several
  proofs made for one reader at one time, whose match numbers show they come from one signature.
  The proof secret is in it so that only the person can work it out: the verifier knows every facts
  number it signed, and could otherwise match any proof to the person. The label hash is in it so
  that two profiles never share one.
- **How it travels:** any way; the main way is as a message's body:

  ```
  { "factsProof": { "key", "name", "version": "1", "time", "to", "shown": [{ "name", "value" }],
    "match": <decimal text>, "proof": <256 bytes> } }
  ```

  It names no folder or profile: the reader takes the profile id and label from the sender's
  folder, as for the verification proof. A field the reader does not know is skipped.
- `factsProof` refuses what `verificationProof` refuses, and also a signature with no facts list,
  more than eight facts, and a fact the list does not hold, before proving anything.
  `checkFactsProof` takes the body, the sender's profile id and label, whom the reader knows
  itself as, and the oldest time it accepts. It answers as `checkVerificationProof` does, with the
  proof in place of `{ key, name }`.
- Eight slots and 256 facts are this circuit's; others are a new circuit and a new setup.

### The setups

A Groth16 proof needs a setup, made once for its circuit: whoever knows all of its secret randomness
could make a false proof. Each proof has its own, in `proof/<name>/setup/`.

- **Phase 1** is public: PSE's Perpetual Powers of Tau, `ppot_0080_16.ptau`, pinned by SHA-256,
  the same file for both proofs.
- **Phase 2** is one contribution, made once by one party with `proof/setup.sh <name>`. One-party
  setups are what there is today; a public setup ceremony is planned once the circuits stop
  changing.
- **Committed:** the proving key, the witness generator (the program that works out a proof's
  private numbers), the proof check key
  (`verification-key.json`, and the same in `src/<name>-key.ts`), and `setup.json`
  ([verification](proof/verification/setup/setup.json), [facts](proof/facts/setup/setup.json)),
  which records the toolchain, phase 1, the contribution's hash, and every file's size and SHA-256.
- circom gives the same bytes every time, so `npm run compile` checks each compiled circuit against
  its `setup.json`: even a line added to a comment fails, as a change means a new setup and version.

### What it costs

Measured in Node 22.23 on a 4-core Intel Xeon at 2.10 GHz with `npm run measure`, each the median
of five after the first in a process, which takes up to 0.3 s more for a proof. With Node's `Buffer`
taken away, as a browser runs them, the proofs take the same time and the steps outside them up to
a third more. No phone was measured.

| | The verification proof | The facts proof, 8 slots at depth 8 |
|---|---|---|
| Constraints | 4,948 | 22,917 |
| The proving key, downloaded once | 3.1 MB | 14.0 MB |
| The witness generator, downloaded once | 3.0 MB | 3.7 MB |
| Making it | about 0.56 s | about 1.8 s, the list's tree included |
| Memory at its most, proving once | about 340 MB | about 390 MB |
| Checking it | about 18 ms | about 18 ms |
| What it carries | an entry body of about 400 bytes | a message body of about 900 bytes, with eight short facts |

On the verifier's side, with 256 facts: signing for a person takes about 0.26 s, and checking that
signature about 90 ms; most of each is the list's tree.

## Use it

```ts
import { newSeed, profileId, verifierNumber } from '@foundationforest/keys'
import { checkFactsProof, checkSignature, checkVerificationProof, factsNumber, factsProof, newFact, signPerson, verificationProof, verifierKey } from '@foundationforest/verifiers'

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

// A reader takes the profile id and label the folder's profile entry states.
const shown = { profileId: await profileId(seed, label), label }
console.log(await checkVerificationProof({ path, body, ...shown })) // { key: verifier.key, name }

// One fact, made for one reader, now.
const time = Date.now()
const facts = await factsProof({ seed, signature, label, show: [{ name: 'city', value: 'Lima' }], time, to: 'the reader', artifacts: setup('facts') })
console.log(await checkFactsProof({ body: facts, ...shown, to: 'the reader', oldest: time - 60_000 })) // facts.factsProof
```

The proofs are async; signing and checking a signature are not.

## Run it

```
npm ci && npm run build   # at the root: every package
cd verifiers
npm run fetch             # both setups' committed files, hash-checked
npm run compile           # needs circom 2.2.3: are these the circuits the setups were made for?
npm run check             # type-check
npm test                  # Node 22.18 or later
npm run measure           # the numbers under What it costs
```

`test/` makes and checks real proofs for keys/'s test person, in folders as hosts/ writes them;
tries every way each must fail, through the library and at the circuit; checks the key and its
signatures against zk-kit's and `test/vectors.json`; runs with no `Buffer`; and runs the example.

## Promises

- A verification proof holds only when that key signed, under that name, for the number the
  prover's proof secret gives at that name, and only on the profile with that profile id.
- It shows which key and name signed and nothing else: not the number, the signature, the facts, or
  the person's other profiles.
- A facts proof shows only facts that verifier signed, and holds only for the reader and the time it
  was made for.
- A verifier learns one number per person and nothing else made from the seed.
- Nothing in these proofs links two of a person's profiles, beyond the facts the person chooses to
  show.

## Limits

- Each setup was made by one party, the Forest Foundation, which ran `proof/setup.sh` and so could
  make a false proof for that circuit.
- A verifier's name beside a proof is a claim; the key is the fact. Anyone can write any name.
- A verification proof copied into another folder whose profile entry states the same profile id
  and label holds there too: nothing in the proof names its folder.
- A verifier can sign for people who do not exist, or for one person twice, on two seeds.
- A verifier knows every fact it signed.
- A leaked verifier key signs for anyone, and a verification proof carries no date to tell one made
  before the leak from one made after.
- A shown fact stays shown: the reader can keep it and pass the proof on, though the proof still
  names the reader it was made for.
- The time in made for is the maker's own word.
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
