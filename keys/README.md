# keys

Part of [Forest's standard](../README.md).

## What it is

Everything a person's seed makes, on their own device: the id of each profile, the main key that
speaks for it, the access keys that do its daily work, the keys that lock its folder and take its
knocks, the number each verifier knows the person by, and a key for each site. Any app that
follows it gets the same ids and keys from the same seed, so no one is tied to one app. It also
fixes how keys sign and how things are locked, so that any app, host or index can check what any
other made. This README is the standard; the library in `src/` follows it, and `test/vectors.json`
pins its answers.

## How it works

A profile is three things, each made from the one before it:

| | What it is | Made from | Changes |
|---|---|---|---|
| **Profile id** | The profile itself: counting, reviews and trust follow it. Its profile entry states it | The seed and the profile's label | Never |
| **Main key** | The one key that speaks for the profile, and where its folder lives. It signs the list of the profile's access keys, and nothing else | The seed and the label | Never |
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
- No secret made from the seed is stored: the app makes the one an action needs, uses it, and drops
  it. Ids and public keys are published.

### The recipe

One rule: a secret and a text give a new secret. The same two always give the same result, and no
result gives its secret back.

- **HKDF-SHA512** (RFC 5869) makes every key: an empty salt, the text's UTF-8 bytes as its info, and
  as many bytes out as the key takes.
- **Inside a proof,** HKDF is too heavy, so two other hashes take its place there. **SHA-256** makes
  the profile id, which has to last. **Poseidon** (circomlib's), a hash that is cheap inside a
  proof, makes the two numbers that only proofs and verifiers use.

| From | Text | With | Gives |
|---|---|---|---|
| The seed | `forest/proof` | HKDF, 31 bytes | The **proof secret**: the only secret a proof ever takes |
| The proof secret | `forest/profile/<label>` | SHA-256 | The profile id |
| The proof secret | `forest/profile/<label>` | Poseidon | The profile's proof number |
| The proof secret | `forest/verifier/<name>` | Poseidon | The person's number at that verifier |
| The seed | `forest/main/<label>` | HKDF, 32 bytes | The main key's secret |
| The seed | `forest/site/<origin>` | HKDF, 32 bytes | A site key's secret |
| The main key's secret | `main` | HKDF, 96 bytes | The main key |
| The main key's secret | `access/<id>` | HKDF, 32 bytes | An access key's secret: the access key as it is handed out |
| The main key's secret | `knock/<n>` | HKDF, 32 bytes | A knock key's secret: the seed of its encryption key itself |
| The main key's secret | `folder/<n>` | HKDF, 32 bytes | A folder key: a key to lock and open with |
| An access key's secret | `sign`, `small` and `encrypt` | HKDF, 88, 56 and 32 bytes | Its three keys |

- **The proof secret** keeps the seed out of every proof. It is 31 bytes so that, read big-endian,
  it is a number a proof takes as it is. Whoever learned it would hold no key the seed makes, but
  could tell which profiles are one person's and make proofs as them (Limits).
- **A text enters a proof as its hash** (`textHash`): the first 24 bytes of the SHA-256 of its UTF-8
  bytes. 24, so that with the proof secret's 31 it fills one SHA-256 block; two texts with the same
  hash would take about 2^96 tries to find. A label or a name is joined to its text with nothing
  between, and the part that varies always comes last, so no label can spell another text.
- **A label** is any text, used exactly as given, so `Tutoring/Seller` and `tutoring/seller` are two
  profiles; the main way is the markets' `<market>/<role>`
  ([markets](https://github.com/foundationforest/markets)).
- **The empty label**, `forest/profile/` alone, gives an id and keys like any other label. No
  market's label is empty, so they are none of the person's profiles. Anyone can keep a folder
  there; the main way is the person's Profiles folder, which keeps what only the person needs,
  locked.
- **A verifier's name** is the text it publishes as its own, such as a domain, used exactly as
  given. The device sends its number once, and the verifier signs it without learning the seed; a
  verifier that changes its key changes no one's number.
- **No text carries a version.** A later change to the recipe takes a new text.

### The profile id

A profile's id is `SHA-256(proof secret ‖ textHash("forest/profile/" ‖ label))`: 32 bytes, written
in base58 (the Bitcoin alphabet), almost always 43 or 44 characters.

- **One per seed per label;** tying a person to one seed is a verifier's job. The same seed and
  label always give the same id, nobody else can make it, and it says nothing of the person's other
  ids.
- **It never changes,** not even when the proofs' math is replaced: SHA-256 is a hash any kind of
  proof can work out, which is why the id uses it though Poseidon would be lighter. The 55 bytes
  hashed fit one SHA-256 block, which keeps the proof small.
- **The proof number** is `Poseidon(proof secret, textHash)` over the same text, both read
  big-endian as numbers. It names the same profile in the form other proofs work out cheaply, and
  only proofs use it. The main key proof ties it to the id.
- **The person's number at a verifier** is the same Poseidon over `forest/verifier/<name>`.

### The main key

Each profile has one main key: SLH-DSA-SHA2-256f (FIPS 205), a signature that rests on hashes alone.

- **Its secret** is HKDF of the seed with `forest/main/<label>`, 32 bytes.
- **The key** comes from HKDF of that secret with `main`, 96 bytes: `SK.seed`, `SK.prf` and
  `PK.seed` in that order, 32 bytes each, as FIPS 205's `slh_keygen_internal` takes them.
- **Its public key** is 64 bytes, and its **fingerprint** is the SHA-256 of those bytes: the
  folder id, where the profile's folder lives ([hosts](../hosts/README.md)).
- **It signs one thing only:** the profile entry, which lists the profile's access keys. It signs
  the bytes as they are, with an empty context and no added randomness (FIPS 205's `slh_sign`, its
  deterministic variant), so the same bytes always get the same signature, 49,856 bytes long.
- **Why this math.** It is the most cautious choice there is: if the newer math under access keys
  ever fails, the main key still stands and can list new ones.
- **Why it signs so little.** Its signatures are large and slow to make, so it only says which keys
  may act, and those do the work.

### The main key proof

A main key cannot be worked out inside a proof: making one takes about seventeen thousand hashes,
far more than a proof on a phone can carry. So a profile shows a proof that names its main key.

The main key proof is a zero-knowledge proof made on the device. It says: I know the secret behind
this profile id, this is its proof number, and this is the main key I name for it.

| Shown to everyone | Kept on the device |
|---|---|
| The profile id | The proof secret |
| The proof number | |
| The hash of the text `forest/profile/<label>` | |
| The main key's fingerprint | |

It checks three things:

1. The id is the SHA-256 of the secret and the text's hash.
2. The proof number is the Poseidon of the same two.
3. The fingerprint is part of the proof, so a proof made for one main key fails for any other.

- **One main key per profile, for good.** A profile's main key is the one its main key proof names.
  A host checks signatures and no proof: the main key proof is an entry of its own in the folder,
  and only readers and indexes check it. An index is expected to hold a profile id to the first
  folder that proved it, so a second folder claiming the same id gains nothing; the standard does
  not yet say how.
- **What the proof cannot say** is that the main key came from the seed: a person could name any
  key they hold. Their other devices could then not make it again.
- **Who checks it:** anyone can, with the verification key here (`checkMainKeyProof`). The check
  says the proof holds for the four values shown; that the text is a label's, and the fingerprint a
  key's, is the reader's to compare (`textHash`, `fingerprintOf`).
- **How it is made:** Groth16 on the BN254 curve, with circom and snarkjs. Its circuit, proving key
  and verification key are in [`proof/`](proof/main-key.circom).
- **Its public numbers.** A number of the proof's field holds less than 32 bytes, so the id and the
  fingerprint each go in as two: their first 16 bytes and their last 16, read big-endian. In the
  circuit's order: the id's two, the proof number, the text's hash, the fingerprint's two.
- **The proof itself** is 256 bytes: its three points whole, eight 32-byte big-endian numbers in
  the order Ethereum's and Solana's BN254 precompiles read, each G2 pair's imaginary part first.

### The setup

A Groth16 proof needs a setup, made once for its circuit. Whoever knows all of its secret randomness
could make a false proof, and nobody could tell it from a real one, so a setup is best made in
public by many people, where one honest one is enough.

- **Phase 1** is public: PSE's Perpetual Powers of Tau, pinned by SHA-256, the same file for every
  proof in the standard.
- **Phase 2** is one contribution, made once by one party with `proof/setup/setup.sh`. One-party
  setups are what there is today; a public setup ceremony is planned once the circuits stop
  changing.
- **Committed:** the proving key, the witness generator (the program that works out a proof's
  private numbers), the verification key, and [`setup.json`](proof/setup/setup.json), which records
  the toolchain, phase 1, the contribution's hash, and every file's size and SHA-256.
- circom gives the same bytes every time, so `npm run compile` checks the compiled circuit against
  `setup.json`. Even a line added to a comment fails: a change means a new setup.
- Every other proof in the standard is set up the same way, in its own directory.

### Access keys

An access key is one secret and the three keys it gives: a **signing key**, which signs entries and
messages; a **small key**, which signs only small signatures (Signatures); and an **encryption
key**, which opens what was locked to it. A profile hands access keys out, to the person's own app,
an AI app, a service or another person. The main key signs nothing but the list, so everything a
profile writes is signed by an access key.

- **Its id** is 16 random bytes, written as 32 lower-case hex characters. An id is never used twice
  in a profile, so a key that ended can never come back as another.
- **Its secret** is HKDF of the main key's secret with `access/<id>`, 32 bytes. It is the access key
  as it is handed out: whoever holds it makes the three keys from it (`accessKeyFrom`).
- **Its signing key** comes from HKDF of that secret with `sign`, 88 bytes. The first 32 are the
  seed of an ML-DSA-87 key (FIPS 204, `ML-DSA.KeyGen_internal`). The last 56, read big-endian,
  taken mod the order of P-384 less one, plus one, are a P-384 private key (FIPS 186-5, A.2.1).
- **Its small key** comes from HKDF with `small`, 56 bytes, made into a P-384 private key the same
  way. It is a key of its own because a key of a full signature may sign nothing else (RFC 10073).
- **Its encryption key** comes from HKDF with `encrypt`, 32 bytes: the seed of an ML-KEM-1024 key
  (FIPS 203) and a P-384 key joined as one, the KEM named MLKEM1024-P384 (Locking).
- **Whoever holds one learns nothing else:** not the seed, the main key, or any other access key.
  The person's own devices can make each of them again from the seed and its id.
- **What it may do,** and where the profile lists it, are [hosts](../hosts/README.md)'s part of
  the standard. The standard does not say which access key an app uses for itself.

| | Public key | What it produces |
|---|---|---|
| Signing key | 2,689 bytes: ML-DSA-87's 2,592, then the P-384 point, 97 | A full signature, about 4.7 KB |
| Small key | 97 bytes: the P-384 point, `04 ‖ x ‖ y` | A small signature, 96 bytes |
| Encryption key | 1,665 bytes: ML-KEM-1024's 1,568, then the P-384 point, 97 | 1,713 bytes for each key something is locked to |

### Signatures

| Signature | Who makes it | Size | Where |
|---|---|---|---|
| The main key's | SLH-DSA-SHA2-256f | 49,856 bytes | The profile entry |
| **Full** | An access key's signing key: its two keys together | About 4.7 KB | Anything public |
| **Small** | An access key's small key | 96 bytes | Only behind a lock |

- **A full signature** is Composite ML-DSA, `id-MLDSA87-ECDSA-P384-SHA512` (RFC 10073), used
  unchanged with an empty context. Both keys sign, and it counts only when both check, so breaking
  one kind of math is not enough to fake it. It is ML-DSA-87's 4,627 bytes, then ECDSA's signature
  as the RFC writes it, which varies by a few bytes: 4,731 at most.
- **A small signature** is ECDSA on P-384 with SHA-384 over the bytes, 96 bytes as `r ‖ s`, each 48
  bytes big-endian. It is for places where a lock already keeps strangers out, such as a
  conversation: nobody without the lock's key can write anything that opens, so the signature only
  tells apart those who hold that key. Someone inside the same lock who had a quantum computer
  could fake one; a stranger could not.
- Anything that has to stand on its own takes a full signature.
- Signing adds no randomness: the same key and bytes always give the same signature (the
  deterministic variants of FIPS 204, FIPS 205 and FIPS 186-5). A check cannot tell, and takes a
  signature made with added randomness too. What a key signs says what it is in its own bytes, so
  signatures carry no words.
- **A signature is not an id.** From an ECDSA signature, anyone can make a second one that checks
  for the same key and bytes, so a full or a small signature has more than one spelling: point at
  what was signed, never at the signature.

### Locking

- **To access keys.** Anyone can lock something so that only the access keys they choose open it.
  The content is locked once, with a fresh 32-byte key, and that key is locked to each access key's
  encryption key with HPKE (RFC 9180) in its base mode, with an empty info and no associated data:
  MLKEM1024-P384 as its KEM (number 0x0051 in HPKE's registry), HKDF-SHA512 (0x0003) and
  AES-256-GCM (0x0002). ML-KEM-1024 and P-384 work together, so what is locked stays closed unless
  both are broken. Written in this order (`lock`, `open`):

  | Bytes | What |
  |---|---|
  | 2 | How many access keys, big-endian: 1 to 65,535 |
  | 1,713 for each | HPKE's 1,665 bytes for that key, then the fresh key locked to it, 48 bytes |
  | 32 | The SHA-256 of the fresh key |
  | The rest | The content, locked with the fresh key as below |

  Whoever opens tries each key's bytes in turn, and takes a fresh key only if its SHA-256 is the
  one written. AES-GCM alone would let whoever locks make something that opens to different content
  for different keys; with the hash, it opens to the same bytes for every key, or to nothing.
- **With a key.** Whoever holds a 32-byte key can lock and open with it (`lockWith`, `openWith`):
  AES-256-GCM with a random 12-byte nonce, written as the nonce, then the locked bytes and their
  tag. A conversation has such a key, and so do a folder's locked entries: a folder key (Knock keys
  and folder keys).

### Knock keys and folder keys

Two more kinds of key come from the main key's secret, each by a count: 1, 2, 3 and so on, in
decimal with no leading zeros. A new count makes a new key; an old one still opens what it opened.

- **A knock key** is an encryption key. HKDF of the main key's secret with `knock/<n>`, 32 bytes,
  is its secret: the seed of an MLKEM1024-P384 key itself, made as an access key's encryption key
  is made from its `encrypt` bytes, with no step between (`knockKey`). Its public encryption key is
  published; its secret is what is handed out, and whoever holds it makes the key (`knockKeyFrom`)
  and opens what was locked to it (`open`).
- **A folder key** is HKDF of the main key's secret with `folder/<n>`, 32 bytes: a key to lock and
  open with (`folderKey`, `lockWith`, `openWith`).
- **Why from the main key's secret:** the seed can always make them again, so no lost note (the
  copy an access key is handed) locks a person out of their own folder, and two devices that move
  to the same count get the same key.
- How they are listed and handed out is [hosts](../hosts/README.md)'s.

### Site keys

A site key is the key the seed gives for one site, a site being an origin, such as
`https://host.example`. No profile lists it. What a site keeps under its id, and what a signature
by it allows, are the site's.

- **Its secret** is HKDF of the seed with `forest/site/<origin>`, 32 bytes (`siteKey`). Its three
  keys come from that secret as an access key's do.
- **Its id** is the SHA-256 of its signing key, in base58 (`siteKeyIdOf`).
- **The origin** is spelled as the
  [HTML Standard serializes an origin](https://html.spec.whatwg.org/#ascii-serialisation-of-an-origin),
  for the [origin the URL Standard gives a URL](https://url.spec.whatwg.org/#concept-url-origin):
  the scheme, `://`, the host as the URL Standard writes it (lower case, an internationalized name
  in its `xn--` form), and a port only when it is not the scheme's default; no path. So an app in
  any language spells it the same; in JavaScript, `URL.origin` gives it. `siteKey` takes no other
  spelling, so one site never gets two keys.
- **One per seed per site:** each origin is in its own text, so two sites cannot tell that two site
  keys are one person's.

### What it costs

Measured in Node 22.23 on a 4-core Intel Xeon at 2.30 GHz with `npm run measure`, each the median
of five after the first in a process. No phone was measured.

| | Making it | Signing, locking or proving | Checking or opening |
|---|---|---|---|
| The main key | about 11 ms | about 0.25 s | about 8 ms |
| An access key | about 7 ms | | |
| A knock key | about 2 ms | | |
| A folder key | about 0.1 ms | | |
| A full signature | | about 10 ms | about 7 ms |
| A small signature | | about 1 ms | about 4 ms |
| Locking to one access key | | about 7 ms | about 9 ms |
| The main key proof, 30,407 constraints | | about 0.9 s, the first in a process 0.2 to 0.3 s more; memory at its most about 410 MB | about 11 ms |

The main key proof needs its proving key, 19.6 MB, and its witness generator, 2.1 MB, downloaded
once. A profile makes the proof once, when it is first made.

### What an app that holds keys should know

The person decides what to do with their keys. An app that holds them should know:

1. The seed and the main keys stay on the person's own devices, behind each one's unlock. The main
   way is a passkey, the device's own unlock, so there is no password to keep; anyone can use an OS
   keychain or a hardware key instead. The recipe is the same whichever is used.
2. The main key is for its one job. Daily work goes through access keys, the person's own app's
   included; which one an app uses for itself, and what that key may do, is the app's choice with
   the person.
3. Access keys are made to be handed out. An AI app, a service or another person acts for a profile
   with an access key the profile lists, never with the seed or a main key.
4. Every proof is made on the device, from the proof secret, never handed to anyone else to make.

## Use it

```ts
import { accessKey, check, checkMainKeyProof, lock, mainKey, mainKeyProof, newAccessKeyId, newSeed, open, profileId, sign, siteKey } from '@foundationforest/keys'

const setup = { wasm: 'proof/setup/main-key.wasm', zkey: 'proof/setup/main-key.zkey' } // from keys/
const seed = newSeed()                                     // 32 random bytes, kept by the app
const id = await profileId(seed, 'tutoring/tutor')         // what reviews and trust follow
const main = await mainKey(seed, 'tutoring/tutor')         // signs only the profile entry
const proof = await mainKeyProof(seed, 'tutoring/tutor', main.publicKey, setup) // names that key
await checkMainKeyProof(proof)                             // true, and proof.id is id
const key = await accessKey(main.secret, newAccessKeyId()) // key.secret goes to whoever it is for
const bytes = new TextEncoder().encode('hello')
check(key.signing, bytes, sign(key, bytes))                // true: a full signature
await open(key, await lock([key.encryption], bytes))       // the bytes again
const site = await siteKey(seed, 'https://host.example')   // site.id is what that site knows it by
```

What is derived with HKDF is async, and so are locking and the proof; signing and checking are not.

## Run it

```
npm ci && npm run build   # at the root: every package
cd keys
npm run fetch             # the setup's committed files, hash-checked
npm run compile           # needs circom 2.2.3: is this the circuit the setup was made for?
npm run check             # type-check
npm test                  # Node 22.18 or later
npm run measure           # the numbers under What it costs
```

`test/` checks every value in `test/vectors.json`, for the seed `00 01 … 1f`, and recomputes each
without the library; checks the library against vectors made by others, RFC 10073's, the HPKE
draft's and NIST's (`test/sources.json`); makes and checks the main key proof; and runs the example
above.

## Promises

- **The same seed gives the same ids and keys,** in any app, on any device, every time.
- **A profile id never changes,** and a seed has one per label: no new key and no new proof gives
  it a second.
- **Nothing ties two profiles together, or two verifiers, or one person's site keys at two sites**
  (Limits). Each id and key is made with its own label's text, each number with its verifier's own
  name, and each site key with its site's origin, so one says nothing of another, as long as no two
  verifiers share a name.
- **Nothing gives the seed back.** HKDF, SHA-256 and Poseidon are each one way, a proof takes only
  the proof secret, and whoever holds an access key learns nothing of the seed, the main key or any
  other key.
- **Nothing leaves the device.** The library talks to no network and stores nothing.

## Limits

- It trusts the app that holds the seed to keep it, and show it to no one else.
- It trusts its pieces, used unchanged: Web Crypto, `@noble/post-quantum`, `@noble/curves`,
  `@noble/hashes`, `@scure/base`, `@scure/bip39`, `poseidon-lite`, `hpke` and `@panva/hpke-noble`,
  and for the proof circom, circomlib and snarkjs.
- No recovery: lose the seed, and every profile is gone; nobody else has them to reset.
- No rotation: a leaked main key loses that profile for good, though it reaches no other profile.
- The main key proof is not post-quantum, and its setup was made by one party, who could fake one
  (The setup). Whoever can fake one can prove any profile id for a folder of their own, to every
  index that has not yet seen the id proved by its real folder.
- Nothing yet holds a profile id to the first folder that proved it: that is an index's, and the
  standard does not yet say how.
- Whoever learns the proof secret can tell which profiles are one person's, make proofs as them,
  and prove a folder of their own for any profile of theirs, to every index that has not yet seen
  its real folder.
- A site key is the person's, not a profile's: a site that sees it beside a profile, or beside two,
  learns they belong together.
- A small signature can be faked by someone inside the same lock who has a quantum computer.
- The KEM that locking uses has its number in HPKE's registry, but the document that defines it,
  draft-ietf-hpke-pq, is not final and can still change.
- A key locks at most 2^32 things: past that, random nonces come too close to repeating (NIST SP
  800-38D). What is locked shows its size, and how many access keys it is locked to.
- No wiping of memory: JavaScript cannot promise bytes are erased; an app closes the page, the
  library cannot.
- Tested in Node only, though written to run in a browser too.

## FAQ

**What if the wrong app gets the seed?**
It has everything the seed makes, and nothing takes it back: every profile's main key (labels are
public), so it lists its own access keys and then signs and opens as each profile; and the proof
secret, so it makes proofs as the person. The only way out is a new seed and new profiles.

**Why does a profile have an id and a main key, and not one key that is both?**
They do different jobs with different math. The id has to be worked out inside a proof, so that a
seed gets exactly one per label. The main key has to be the most cautious signature there is, and
that kind is far too heavy to work out inside a proof. So counting, reviews and trust follow the
id, the folder lives at the main key, and a proof ties the two.

**Why is an access key one secret, when it holds three keys?**
So that handing one out is handing over 32 bytes, and no one has to agree on how to pack three
private keys. Each key still has its own text, so none can be turned into another.
