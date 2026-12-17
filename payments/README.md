# payments

Part of [Forest's standard](../README.md). Down: [escrows](escrows/README.md), the exact rules, and [escrows/solana](escrows/solana/README.md), the one program so far.

## In short

- **What:** Parked: not in use, and open to change. How two people who just met could pay each other safely, with nobody in the middle. The tool is an escrow: a small program on a public chain that holds the money and lets it out only in the ways both sides agreed before the deal.
- **Why it is a shared rule:** Both sides' apps must read an escrow's rules the same way. And once the program is on the chain nobody runs it, Forest included, so there is no service to trust or to leave.
- **Where it stands:** No app offers it: for now people pay each other directly, however they like. One early version runs on a Solana network where no real money moves. It is tested, not audited.
- **Never:** Forest never holds the money people pay each other, and the program takes no cut of it.
- **Try it:** the program's own tests run on your machine, with no chain: see [Run it](escrows/solana/README.md#run-it).
- **Help wanted:** This is the least finished part of Forest. If you know escrows, chains or payments, the [open questions](#open-questions) are where help counts most. [Open an issue](https://github.com/foundationforest/standards/issues/new/choose), or write to support@forest.foundation.

## How an escrow works

Before a deal, the two sides agree on a few rules. The payer puts the money in, and it waits there. The money is a token on the chain, such as one made to track the US dollar. It can come out only in these ways:

- **Either side gives.** The payer can always release everything to the other side, and the other side can always give everything back. Being generous needs nobody's permission.
- **The payer takes back, if the rules allow it.** For example: all of it until a week before an event, half until the day before, none after.
- **Both agree** on any split, together.
- **An arbiter decides,** if both named one at the start. Any key but the two sides' can be one: a friend, a service. Or none.
- **The clock ends it.** After the last date, the money goes to the side the rules name, unless one side stopped it before then.

A stop moves no money. It only means the clock no longer ends the deal, so the money leaves by one of the other ways. Nobody else can move it, Forest included. One program runs every deal, so a new kind of deal is new rules, never new code.

| Deal | Rules |
|---|---|
| Paid in a week unless stopped | No take-back. After a week, to the recipient |
| A concert ticket | All back until a week before, half back until the day before. A day after the event, to the seller |
| A rental deposit | No take-back. Two weeks after the lease ends, back to the payer unless the owner stops it |

The rules are fixed when an escrow opens and are part of its address, so money sent there counts only toward that exact deal. How they are written, and every move, is in [escrows](escrows/README.md). The program, with the tests behind each move, is in [escrows/solana](escrows/solana/README.md).

## Planned

Each line is planned, not built.

- **A pay address for each profile,** made from your seed and the profile's label, so any app finds it again. Its recipe will go in [keys](../keys/README.md). It is written nowhere public: you hand it to whoever is about to pay you, in your conversation.
- **Smaller once it ends.** Today an escrow's account stays on the chain for good after the deal. The plan is to close it and return its deposit, keeping only a small marker so money sent late can still go back to the payer.
- **Before real money,** an outside review of the program. Until then, an app that offers it can cap how much one escrow holds.
- **Where real money moves, it cannot change.** Once deployed there, nobody can edit it, Forest included. A new version is a new program at a new address, and the old ones keep working.

## Open questions

Not decided. Ideas and pushback welcome.

- **Fees without linking.** Every transaction on Solana costs a fraction of a cent, paid in SOL. If one account pays that for two of your profiles, it ties them together on the chain. How should each profile pay its own way?
- **Moving your own money.** Sending money from one of your profiles to another ties them together for anyone watching the chain. Private transfers could fix that later. Which, and when?
- **Swaps.** Trading one thing on a chain for another, such as a ticket for dollars, can already be one transaction both sides sign. Should an escrow also hold the second side, for swaps that take time?
- **Other chains.** Only Solana has a version. Another chain needs its own program, with the same rules.
- **An AI that pays.** Perhaps a spending limit on the chain that you can take back at any time. Never a right inside an access key.
- **Where the money comes from.** Exchanges, banks and cards are each app's choice, not this standard's.

## Limits

- Not in use, and only on a Solana network where no real money moves: no real money has moved through it.
- Tested, not audited.
- Without an arbiter, a stop can hold the money for good: only giving or agreeing moves it then. A deal that may need a third view names an arbiter at the start.
- One escrow holds one payment. A rule about many payments at once cannot be written as one escrow.
- The maker of a dollar token keeps its powers: it can freeze a balance, even inside an escrow.

The full list, with the test behind each, is in [escrows/solana](escrows/solana/README.md#limits) and its [security checklist](escrows/solana/security-checklist.md).

## FAQ

**Why a program on a chain, and not a payment service?**
A service holds your money and can change its rules. A program on a chain holds it only by the rules both sides set before the deal, and where real money moves nobody will be able to change it, Forest included. There is nothing to run, so nothing to switch away from.

**Does paying through an escrow count for reviews or trust?**
No. A payment proves nothing about a deal: two people who agree can send money through an escrow and back for a few cents. Reviews rest on handshakes instead, and our index counts nothing from payments. An escrow's record is for its two sides and their arbiter.

**We disagree and there is no arbiter. Why does the money stay?**
Nobody else can move it: it stays until the two of you agree, or one of you gives. A default that overrode a stop would reward whoever waits. If you want someone to decide, choose an arbiter at the start.
