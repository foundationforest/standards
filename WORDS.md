# Words

Forest uses plain words for its own things. Each is defined once here, in plain words, with the word a developer may know it by. The exact rules are in each directory's README.

## You and your profiles

| Word | What it means |
|---|---|
| **seed** | Your one secret: 32 random bytes, kept behind a passkey on your device and written out as 24 words. Everything below is made from it, by the recipe in [keys](keys/README.md). |
| **profile** | One of your identities, one per role, such as a tutor or a guest. A seed makes a separate profile for each, and nothing ties them together by design. |
| **label** | The text a profile is made from, such as `tutoring/tutor`. One seed and one label always make the same profile. |
| **People** | Your one profile for people who know you, at the label `people`. Your connections live there, and so does the trust an index gives you. |
| **Profiles folder** | Your private folder, at the empty label. The app keeps your settings, your verifier's signatures and the list of your profiles there, locked. Nobody else reads it. |
| **main key** | The key that speaks for one profile. Its public half is the folder id. It signs the profile entry and handshakes, and it never changes. |
| **access key** | A key that does the daily work for a profile: writing, and reading what is locked. Each device and each AI app gets its own, and any can be ended. |
| **profile id** | A profile's number in proofs, one per seed and label. Only a verification proof shows it. |

## Folders and hosts

| Word | What it means |
|---|---|
| **folder** | Everything one profile has said: its listings, reviews and other entries, each signed. A signed key-value store, in developer terms. |
| **folder id** | Where a folder lives: the public half of its main key. |
| **entry** | One signed item in a folder, at a path, such as a listing or a review. |
| **profile entry** | The entry at the path `profile`, signed by the main key: the folder's hosts, its label and its access keys. |
| **locked** | Encrypted. Only a key handed the secret can open it. |
| **host** | A server that keeps folders online and serves them to anyone. It checks every signature it takes, and cannot open what is locked. |
| **holds** | A host holds a folder while the folder's profile entry names that host. |
| **feed** | A host's public list of every entry it holds, in the order it took them. Indexes read it. |

## Talking

| Word | What it means |
|---|---|
| **conversation** | Messages kept at one host, locked with a key its members share. |
| **knock** | A small locked note left at your hosts that tells you someone started a conversation with you. An encrypted invite, in developer terms. |
| **flag** | A free, unsigned ping that says a conversation has news. |

## Checks and proofs

| Word | What it means |
|---|---|
| **verifier** | A service that checks something about you, most often that you are one real person, and signs it. |
| **verifier's signature** | What a verifier signs for you: your number at that verifier, and facts such as your name. You keep it locked in your Profiles folder. |
| **number at a verifier** | A number your seed makes for one verifier. It is all a verifier learns from your seed. |
| **verification proof** | A proof your device makes that a verifier signed for this profile's seed, without showing the seed or the number. A zero-knowledge proof, in developer terms. |
| **facts proof** | A proof that shows one reader the facts you choose from a verifier's signature, up to eight. |
| **made for** | What a proof names as its place: a folder, or one reader at one time. It fails anywhere else. |
| **setup** | The one-time files every proof of one kind relies on. Ours were made by one party, the Forest Foundation, and a public setup is planned. |

## Trust and ranking

| Word | What it means |
|---|---|
| **index** | A service that reads the hosts, checks everything itself, and ranks what it finds. Each index ranks its own way. |
| **review** | A score and words about how a deal went, in one market. |
| **report** | An entry saying someone dealt dishonestly. |
| **connection** | An entry in People saying two people know each other. It counts when both hold one. |
| **handshake** | A small note signed by your main key that lets one person review or report you. You give it in a conversation, before the deal. |
| **confidence** | How sure an index is that a real person is behind a profile. |
| **trust** | Our index's number for a person, from their connections, lowered by reports. |
| **voice** | How much a person's connections, reviews and reports weigh at our index. |

## Markets

| Word | What it means |
|---|---|
| **market** | Where two sides find each other, paid or free, such as tutoring. |
| **role** | One side of a market, such as tutor or student. |
| **shape** | A small file saying what a listing and a review hold in one market, in [shapes](https://github.com/foundationforest/shapes). A schema, in developer terms. |
| **record** | A shape for what a person keeps for themselves, such as a calendar. Planned, none built. |

## Paying for storage

| Word | What it means |
|---|---|
| **credits** | What a write costs at our host. One credit is one US cent. |
| **piece** | A twentieth of a credit that does not say who paid: a blind token the host signed without seeing (Privacy Pass). |
| **gift** | Credits a verifier hands out with a check. |

## Paying each other (parked)

| Word | What it means |
|---|---|
| **escrow** | A small program on a public chain that holds a deal's money and lets it out only in the ways both sides agreed before the deal. Not in use yet. |

## The test network

| Word | What it means |
|---|---|
| **test network** | Forest as it is open now: free to use, and everything in it deleted before the real launch. |
| **test offer** | A listing by a made-up test person. Its title, like each of their reviews, ends in "(test)". |
