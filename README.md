# standards

The rules every Forest app and service shares. They fix only what two strangers' software must agree on: how a seed makes keys, how a folder is written and read, how profiles talk, what a verifier signs, what an index publishes. Each directory holds one page of exact rules, a library that follows them, and tests that try to break them.

New here? Forest's own words are defined once, in [Words](WORDS.md). The map of all of Forest is on [the front page](https://github.com/foundationforest). For now Forest is a test network, so anything here can still change.

Found a hole, or something unclear? [Open an issue](https://github.com/foundationforest/standards/issues/new/choose), or write to support@forest.foundation.

## What goes in, and what stays out

A rule is only for what a person cannot see or cannot leave. A forged entry is something nobody could see, so signatures are a rule here. A higher price is something everybody sees and can walk away from, so prices are not.

A host, verifier or index that misbehaves in plain sight loses people, because they switch. So the standard has one job: keep switching possible. No rule here tries to stop a service from turning bad, and none covers what a service can decide for itself.

| Not in here | Whose choice it is |
|---|---|
| Prices and limits | Each host |
| Whom to check, and how | Each verifier |
| What counts, and how it ranks | Each index |
| What a listing or a review holds | Each market's shape, in [shapes](https://github.com/foundationforest/shapes) |
| How the seed is kept, which services to use, what to show | Each app, with the person |

## The directories, in reading order

| Directory | What it fixes | Who follows it | One that follows it |
|---|---|---|---|
| [keys](keys/README.md) | How one seed makes every id and key, and how things are signed and locked. The same seed gives the same profiles in any app. | Any app that holds a seed, and anyone checking a signature | [app](https://github.com/foundationforest/app) |
| [hosts](hosts/README.md) | How a profile's folder is written, kept and read. Every reader checks every signature itself. | Hosts and apps | [services/host](https://github.com/foundationforest/services/tree/main/host) |
| [hosts/conversations](hosts/conversations/README.md) | How profiles talk: conversations, and the knock, a small note that tells you one is waiting. A host carries them and cannot read them. | Hosts and apps | [services/host](https://github.com/foundationforest/services/tree/main/host) |
| [verifiers](verifiers/README.md) | What a verifier signs, and the two proofs your device makes from it: that a checked person is behind a profile, and, for one reader you choose, facts about you such as your name. | Verifiers, apps, anyone checking a proof | [services/verifier](https://github.com/foundationforest/services/tree/main/verifier) |
| [indexes](indexes/README.md) | What an index must publish, and the two proofs your device makes from it. One adds up the reports on your profiles in the markets the index counts. The other carries your trust from one profile to another. Neither shows which profiles are yours. | Indexes, apps, anyone checking a proof | [services/index](https://github.com/foundationforest/services/tree/main/index) |
| [payments](payments/README.md) | Parked: not in use. How two people could pay each other safely, with nobody in the middle: an escrow on a public chain. | | |

## How each page is laid out

Every directory's README opens with **In short**, a few lines on what the part is and why, then the same seven sections (parked payments has a shorter page): What it is, How it works, Use it, Run it, Promises, Limits, FAQ. If you read only two sections, read **Promises** (what the part guarantees to anyone building on it, with tests that try to break each promise) and **Limits** (where the part stops).

## Run it

With Node 22.18 or later, at the repo's root:

```sh
npm ci
npm run build   # every directory, in order
npm run check   # type checks everywhere
```

Each directory's own tests are in its **Run it**. `verifiers` and `indexes` compile their circuits first, which needs circom 2.2.3.

## How it changes

After the real launch, a change comes as a new version beside the old one, so old and new apps keep working together. Anyone can propose one by pull request.

Everything here is Apache-2.0 ([LICENSE](LICENSE)).
