# keys

Part of [Forest's standard](../README.md).

## In short

- **What:** The recipe that turns one secret, your seed, into everything a person needs: a separate profile for each role, the key that speaks for each profile, and the keys you hand out for daily work. It also fixes how things are signed and locked (encrypted), so what one app makes, any other can check.
- **Why it is a shared rule:** If every app made keys its own way, your profiles would be stuck in the app that made them. With one recipe, the same seed opens the same profiles in any app, so leaving an app costs nothing.
- **Makes impossible:** Getting the seed back from anything made with it. Telling from two of your profiles that they are one person's, as long as your seed and its proof secret stay yours. ([Promises](#promises))
- **Leaves open:** how an app keeps your seed, and which profiles it makes for you.
- **Stops:** It trusts the app that holds the seed: whoever has the seed has every profile. There is no recovery: lose the seed and its profiles are gone, because nobody else ever had them. Everyday signatures would not survive a quantum computer; the main key would. ([Limits](#limits))
- **Try it:** `npm ci && npm run build` at the repo's root, then `cd keys && npm test`. Node 22.18 or later.
- **One that follows it:** the [app](https://github.com/foundationforest/app).

## What it is

Everything a person's seed makes, on their own device: the id of each profile, the main key that
speaks for it, the access keys that do its daily work, the keys that lock its folder and take its
knocks, and the number each verifier knows the person by. Any app that follows it gets the same ids
and keys from the same seed, so no one is tied to one app. It also fixes how keys sign and how
things are locked, so that any app, host or index can check what any other made. This README is
the standard; the library in `src/` follows it, and `test/vectors.json` pins its answers.

## How it works

A profile is three things. Its id and its main key are each made from the seed and the label,
neither from the other, and they are not one key: the id is worked out inside a proof, and the main
key's signature is too heavy to work out there.

| | What it is | Made from | Changes |
|---|---|---|---|
| **Profile id** | The profile's id: one seed and one label always give the same one, and only a verification proof backs it ([verifiers](../verifiers/README.md)) | The seed and the profile's label | Never |
| **Main key** | The one key that speaks for the profile. Its public key is the folder id, where the profile's folder lives. It signs the list of the profile's access keys, and nothing else | The seed and the label | Never |
| **Access keys** | The keys that sign and open everything else | The main key's secret and a random id | Whenever the person wants |

A folder that takes part in no market needs no profile id: it is a main key and its access keys
([hosts](../hosts/README.md)).

### The seed

- 32 random bytes (`newSeed`). How an app makes, keeps and unlocks it is the app's: nothing here
  needs it to leave the device, or to be held longer than making a key takes.
- 24 words can spell it (`exportWords`, `importWords`): BIP39's words for the 32 bytes themselves,
  without BIP39's PBKDF2 step, which would hash the words into another seed.
- Whoever controls the app that holds the seed controls the seed. A web app's code arrives from its
  server on each visit; an installed app's does not.
- The library stores no secret: a call makes the one asked for, from the seed or the main key's
  secret, and makes it again when asked again. An access key's secret is kept by whoever it was
  handed to. Ids and public keys are published.

### The recipe

One rule: a secret and a text give a new secret. The same two always give the same result, and no
result gives its secret back.

- **HKDF-SHA512** (RFC 5869) makes every key: an empty salt, the text's UTF-8 bytes as its info, and
  as many bytes out as the key takes.
- **Poseidon** makes the numbers proofs work with: the profile id and the person's number at each
  verifier. It is circomlib's, over BN254's field with two inputs: a width of 3, 8 full rounds and
  57 partial, and x^5 (`poseidon-lite`'s `poseidon2`). HKDF is too heavy to work out inside a proof;
  Poseidon is cheap there.

| From | Text | With | Gives |
|---|---|---|---|
| The seed | `forest/proof` | HKDF, 31 bytes | The **proof secret**: the only secret a proof ever takes |
| The proof secret | `forest/profile/<label>` | Poseidon | The profile id |
| The proof secret | `forest/verifier/<name>` | Poseidon | The person's number at that verifier (`verifierNumber`): a bigint, written in decimal where it travels |
| The seed | `forest/main/<label>` | HKDF, 32 bytes | The main key's secret |
| The main key's secret | `main` | HKDF, 48 bytes | The main key |
| The main key's secret | `access/<id>` | HKDF, 32 bytes | An access key's secret: the access key as it is handed out |
| The main key's secret | `knock/<n>` | HKDF, 32 bytes | A knock key's secret: its encryption key's private key itself |
| The main key's secret | `folder/<n>` | HKDF, 32 bytes | A folder key: a key to lock and open with |
| An access key's secret | `sign` and `encrypt` | HKDF, 32 bytes each | Its two keys |

- **The proof secret** keeps the seed out of every proof (Limits). It is 31 bytes so that, read
  big-endian, it is a number a proof takes as it is.
- **A text enters Poseidon as its hash** (`textHash`): the first 24 bytes of the SHA-256 of its
  UTF-8 bytes, read big-endian, a number a proof takes as it is. Two texts with the same hash would
  take about 2^96 tries to find. A label or a name is joined to its text with nothing between, and
  the part that varies always comes last, so no label can spell another text.
- **A label** is any text, used exactly as given, so `Tutoring/Seller` and `tutoring/seller` are two
  profiles; the main way is the markets' `<market>/<role>`
  ([shapes](https://github.com/foundationforest/shapes)).
- **The empty label** gives a main key like any other label, from `forest/main/` alone. No
  market's label is empty, so no profile of the person's uses it. Anyone can keep a folder at that
  key; the main way is the person's Profiles folder, which lives at the empty label's main key,
  keeps what only the person needs, locked, and needs no profile id.
- **A verifier's name** is the text it publishes as its own, such as a domain, used exactly as
  given. The device sends its number once, and the verifier signs it without learning the seed; a
  verifier that changes its key changes no one's number.
- **No text carries a version.** A later change to the recipe takes a new text.

### The profile id

A profile's id is `Poseidon(proof secret, textHash("forest/profile/" ‖ label))`, both read
big-endian as numbers (`profileId`).

- **Written** as its 32 bytes, big-endian, in base58 (the Bitcoin alphabet): almost always 43 or 44
  characters. That is its one spelling: 32 bytes, no fewer, that spell a number below BN254's `r`
  (`BN254_R`), the order of the field proofs work in. `profileIdNumber` gives back the number and
  refuses anything else.
- **One per seed per label;** tying a person to one seed is a verifier's job.

### The main key

Each profile has one main key: SLH-DSA-SHA2-128f (FIPS 205), a signature that rests on hashes alone.

- **Its secret** is HKDF of the seed with `forest/main/<label>`, 32 bytes.
- **The key** comes from HKDF of that secret with `main`, 48 bytes: `SK.seed`, `SK.prf` and
  `PK.seed` in that order, 16 bytes each, as FIPS 205's `slh_keygen_internal` takes them.
- **Its public key** is 32 bytes. In base58, it is the folder id, where the profile's folder lives
  ([hosts](../hosts/README.md)).
- **It signs two things:** the profile entry, which lists the profile's access keys, and a
  handshake, which the shapes define. It signs the bytes as they are, with an empty context
  (FIPS 205's `slh_sign`), a signature 17,088 bytes long.
- **One rule keeps the two apart.** What the main key signs is the canonical text of one object. A
  profile entry's has `path` equal to `profile` (in the blocks hosts sign an entry in); anything else
  the main key signs has no `path`. So nothing it signs can be read as a profile entry but a profile
  entry, and it signs no other entry ([hosts](../hosts/README.md)).
- **Why this math.** It is the most cautious choice there is, and it cannot be changed later, since
  the folder lives at it. 128f is its normal level, in the variant that signs fast.
- **Why it signs so little.** Its signatures are large, so it only says which keys may act, and
  those do the work.

### Access keys

An access key is one secret and the two keys it gives: a **signing key**, which signs entries and
messages, and an **encryption key**, which opens what was locked to it. A profile hands access keys
out, to the person's own app, an AI app, a service or another person.

- **Its id** is 16 random bytes, written as 32 lower-case hex characters. An id is never used twice
  in a profile, so a key that ended can never come back as another.
- **Its secret** is HKDF of the main key's secret with `access/<id>`, 32 bytes. It is the access key
  as it is handed out: whoever holds it makes the two keys from it (`accessKeyFrom`).
- **Its signing key** comes from HKDF of that secret with `sign`, 32 bytes: an Ed25519 private key
  as RFC 8032 takes it.
- **Its encryption key** comes from HKDF with `encrypt`, 32 bytes: an X-Wing private key, the seed
  its key pair is made from (Locking).
- **Whoever holds one learns nothing else:** not the seed, the main key, or any other access key.
  The person's own devices can make each of them again from the seed and its id.
- **What it may do,** and where the profile lists it, are [hosts](../hosts/README.md)'s part of
  the standard. The standard does not say which access key an app uses for itself.

| | Public key | What it produces |
|---|---|---|
| Signing key | 32 bytes | A signature, 64 bytes |
| Encryption key | 1,216 bytes: ML-KEM-768's 1,184, then X25519's 32 | 1,168 bytes for each key something is locked to |

### Signatures

| Signature | Who makes it | Size | Where |
|---|---|---|---|
| The main key's | SLH-DSA-SHA2-128f | 17,088 bytes | The profile entry, and a handshake |
| An access key's | Ed25519 (RFC 8032) | 64 bytes | Everything else |

- **Signing.** The library adds no randomness (`sign`, as RFC 8032 signs; `signMain`, `slh_sign`'s
  deterministic variant), so from it the same key and bytes give the same signature. A check takes
  any signature that checks, and whoever holds a key can sign the same bytes again with other
  randomness: point at what was signed, never at the signature. What a key signs says what it is in
  its own bytes, so signatures carry no words.
- **Why Ed25519.** It is small, fast and everywhere, and it can be replaced later (Limits). What
  cannot, the main key and what is locked, is post-quantum.
- **One check rule** (`check`), the same in every app, so two apps never disagree on whether a
  signature checks. RFC 8032 and FIPS 186-5 each allow more than one, and libraries that call
  themselves strict differ, so the rule is written out in full. With A the signing key, R the
  signature's first 32 bytes and S its last 32, read little-endian, a signature checks only when:
  1. A and R are points on the curve, each written canonically: y below p (2^255 - 19), and no
     negative zero (x = 0 with its sign bit set);
  2. S is below L, the order of the base point B;
  3. A is not of small order: [8]A is not the identity;
  4. [8][S]B = [8]R + [8][k]A, with k = SHA-512(R ‖ A ‖ the bytes) read little-endian, mod L, as
     RFC 8032 computes it.

  `@noble/curves` runs exactly this with `zip215: false`. Web Crypto's Ed25519 does not: in Node,
  it disagrees with this rule on 5 of the 12 published edge cases, 0, 1, 4, 5 and 11
  (`test/sources.json`). An app checks with a library that runs this rule.

### Locking

- **To access keys.** Anyone can lock something so that only the access keys they choose open it.
  The content is locked once, with a fresh 32-byte key, and that key is locked to each access key's
  encryption key with HPKE (RFC 9180) in its base mode, with an empty info and no associated data:
  X-Wing as its KEM (MLKEM768-X25519, number 0x647a in HPKE's registry), HKDF-SHA512 (0x0003) and
  AES-256-GCM (0x0002). ML-KEM-768 and X25519 work together, so what is locked stays closed unless
  both are broken. Written in this order (`lock`, `open`):

  | Bytes | What |
  |---|---|
  | 2 | How many access keys, big-endian: 1 to 65,535 |
  | 1,168 for each | X-Wing's 1,120 bytes for that key (`ENCAPSULATION_LENGTH`), then the fresh key locked to it, 48 bytes |
  | 32 | The SHA-256 of the fresh key |
  | The rest | The content, locked with the fresh key as below |

  Whoever opens tries each key's bytes in turn, and takes a fresh key only if its SHA-256 is the
  one written. AES-GCM alone would let whoever locks make something that opens to different content
  for different keys; with the hash, it opens to the same bytes for every key, or to nothing.
- **Why X-Wing.** ML-KEM-768 with X25519 is the level the web locks at by default, as TLS's
  X25519MLKEM768. Of the ML-KEM-768 hybrids in HPKE's registry, X-Wing has a draft of its own with
  test vectors, and is the smallest.
- **With a key.** Whoever holds a 32-byte key can lock and open with it (`lockWith`, `openWith`;
  `newKey` makes a random one): AES-256-GCM with a random 12-byte nonce, written as the nonce, then
  the locked bytes and their tag. A conversation has such a key, and so do a folder's locked
  entries: a folder key (Knock keys and folder keys).

### Knock keys and folder keys

Two more kinds of key come from the main key's secret, each by a count: 1, 2, 3 and so on, in
decimal with no leading zeros. A new count makes a new key; an old one still opens what it opened.

- **A knock key** is an encryption key. HKDF of the main key's secret with `knock/<n>`, 32 bytes,
  is its secret: X-Wing's private key itself, made into a key pair as an access key's encryption key
  is made from its `encrypt` bytes, with no step between (`knockKey`). Its public encryption key is
  published; its secret is what is handed out, and whoever holds it makes the key (`knockKeyFrom`)
  and opens what was locked to it (`open`).
- **A folder key** is HKDF of the main key's secret with `folder/<n>`, 32 bytes: a key to lock and
  open with (`folderKey`, `lockWith`, `openWith`).
- **Why from the main key's secret:** the seed can always make them again, so no lost note (the
  copy an access key is handed) locks a person out of their own folder, and two devices that move
  to the same count get the same key.
- How they are listed and handed out is [hosts](../hosts/README.md)'s.

### What it costs

Measured in Node 22.23 on a 4-core Intel Xeon at 2.30 GHz with `npm run measure`, each the median
of five after the first in a process. No phone was measured.

| | Making it | Signing or locking | Checking or opening |
|---|---|---|---|
| The main key | about 4 ms | about 65 ms | about 5 ms |
| An access key | about 3 ms | | |
| A knock key | about 1.4 ms | | |
| A folder key | about 0.1 ms | | |
| A signature | | about 1.2 ms | about 1.5 ms |
| Locking to one access key | | about 3.5 ms | about 4.6 ms |

### What an app that holds keys should know

The person decides what to do with their keys. An app that holds them should know:

1. The seed and the main keys stay on the person's own devices, behind each one's unlock. The main
   way is a passkey, the device's own unlock, so there is no password to keep; anyone can use an OS
   keychain or a hardware key instead. The recipe is the same whichever is used.
2. Nobody else is handed the seed, a main key or the proof secret: an AI app, a service or another
   person acts with an access key, and every proof is made on the device.

## Use it

```ts
import { accessKey, check, lock, mainKey, newAccessKeyId, newSeed, open, profileId, sign } from '@foundationforest/keys'

const seed = newSeed()                                     // 32 random bytes, kept by the app
const id = await profileId(seed, 'tutoring/tutor')         // the same for this seed and label
const main = await mainKey(seed, 'tutoring/tutor')         // signs the profile entry and a handshake
const key = await accessKey(main.secret, newAccessKeyId()) // key.secret goes to whoever it is for
const bytes = new TextEncoder().encode('hello')
check(key.signing, bytes, sign(key, bytes))                // true
await open(key, await lock([key.encryption], bytes))       // the bytes again
```

Making a key or an id from a secret is async (`knockKeyFrom` too, though it runs no HKDF), and so
are locking and opening; signing, checking and making something random are not.

## Run it

```
npm ci && npm run build   # at the root: every package
cd keys
npm run check             # type-check
npm test                  # Node 22.18 or later
npm run measure           # the numbers under What it costs
```

`test/` checks every value in `test/vectors.json`, for the seed `00 01 … 1f`, and recomputes each
without the library; checks the library against vectors made by others, RFC 8032's, the check
rule's edge cases, NIST's, X-Wing's and the HPKE draft's (`test/sources.json`); and runs the
example above.

## Promises

- **The same seed gives the same ids and keys,** in any app, on any device, every time, each from
  its own input: a label, a verifier's name, a key's id or a count.
- **A profile id never changes,** and a seed has one per label: no new key and no new proof gives
  it a second.
- **Nothing ties two profiles together, or two verifiers** (Limits). Each id and key is made with
  its own label's text, and each number with its verifier's own name, so one says nothing of
  another, as long as no two verifiers share a name.
- **Nothing made from the seed gives it back.** HKDF, SHA-256 and Poseidon are each one way, a
  proof's circuit takes only the proof secret, and whoever holds an access key learns nothing of the
  seed, the main key or any other key.
- **The library sends and stores nothing.** It talks to no network and writes no file: what leaves
  the device is the app's choice.

## Limits

- It trusts the app that holds the seed to keep it, and show it to no one else: labels are public,
  so whoever has the seed has every profile, and nothing takes it back.
- It trusts its libraries, used unchanged: Web Crypto, `@noble/post-quantum`, `@noble/curves`,
  `@noble/hashes`, `@scure/base`, `@scure/bip39`, `poseidon-lite`, `hpke` and `@panva/hpke-noble`.
- No recovery: lose the seed, and every profile is gone; nobody else has them to reset.
- No rotation: a leaked main key loses that profile for good, though it reaches no other profile.
- Ed25519 is not post-quantum. On the day it breaks, a signature from before that day no longer
  proves who wrote it, and the main key, which is post-quantum, lists new keys.
- The id is a Poseidon hash over BN254's numbers, so any later kind of proof has to work out that
  same hash.
- Whoever learns the proof secret holds no key the seed makes, but can tell which profiles are one
  person's, and make proofs as them.
- The KEM that locking uses has its number in HPKE's registry, but the documents that define it,
  draft-ietf-hpke-pq and X-Wing's own draft, are not final and can still change.
- A key locks at most 2^32 things: past that, random nonces come too close to repeating (NIST SP
  800-38D). What is locked shows its size, and how many access keys it is locked to.
- A lock does not protect its own slots: whoever carries it can cut one, and the key it was for then
  finds a lock that does not open.
- No wiping of memory: JavaScript cannot promise bytes are erased; an app closes the page, the
  library cannot.
- Tested in Node only, though written to run in a browser too.

## FAQ

**Why is an access key one secret, when it holds two keys?**
So that handing one out is handing over 32 bytes, and no one has to agree on how to pack two
private keys. Each key still has its own text, so neither can be turned into the other.
