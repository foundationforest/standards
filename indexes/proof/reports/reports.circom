pragma circom 2.2.3;

include "poseidon.circom";
include "comparators.circom";
include "bitify.circom";
include "binary-merkle-root.circom";

// The reports proof (../../README.md, The reports proof): "for each of these labels, the reports
// this list holds on my profile id under it are counted, and they add up to this total; and the
// profile this is shown on is mine, and I made this for its folder."
//
// What is public, and who works it out: the reader takes `root` and the labels from the index's
// signing, which the proof's entry carries; `labels` is Poseidon of this slice's label hashes, in
// order, 0 for a blank slot, which the reader works out from those labels; `profileId` is the
// entry's, `labelHash` the hash of the label the folder's profile entry states, and `madeFor` the
// hash of that folder (verifiers' madeForOf). `total` is what the proof says. All else is private.
//
// Why each slot counts the person's own profile, and nothing else:
//   - One proof secret stands behind everything: `profileId` must be Poseidon(secret, labelHash),
//     and nobody can find a second secret that gives the same profile id, so the secret is the one
//     behind the profile this is shown on. Each slot's profile id is Poseidon(secret, its label
//     hash): the person's own profile under that label, whether or not they use it. Nobody picks it.
//   - The index's list is a tree of depth DEPTH, every leaf Poseidon(number, next, reports), sorted
//     by number, the first leaf number 0 and the last leaf's next 2^252, with 0s as padding beyond
//     the last line. A slot's leaf must be in the tree under `root` by a path of exactly DEPTH
//     steps, so it is a line the index wrote: no node inside the tree passes for a leaf, and a
//     padding 0 is no Poseidon hash anyone can open.
//   - A profile id takes 254 bits, and circomlib's comparators take at most 252, so a list sorts
//     by a profile id's number, its lowest 252 bits (ListNumber). The slot's leaf must answer for
//     that number: its number at or below it and its next above. In a list built right, sorted with
//     no number twice, exactly one leaf does: the profile's own line when it is listed, or else the
//     line just below it, which shows it is not. Equal, the slot counts the line's reports; below,
//     it counts 0. So a listed profile cannot pass as unlisted, and no slot can count another line.
//   - A slot whose label hash is 0 is blank, and counts 0. No text hashes to 0, so only the slots
//     the reader expects blank are: `labels` fixes every slot's label hash. A blank is still looked
//     up like any other slot, which keeps every slot's constraints the same.
//
// What the circuit trusts the index for: a list built right, as above, its numbers below 2^252 and
// its nexts at most 2^252, so the comparisons take them as they are, and its counts below 2^32. A
// list built otherwise is the index's to answer for, as its counts are.
//
// The root is never 0: it is the last of DEPTH Poseidon hashes, and nobody can find a Poseidon
// input that hashes to 0. zk-kit's BinaryMerkleRoot answers 0 only for a path longer than its
// MAX_DEPTH, and every path here is exactly DEPTH long.
//
// Poseidon, the bits and the comparisons are circomlib's, and the path is zk-kit's
// binary-merkle-root 2.0.0, its length fixed at DEPTH: the pieces verifiers' facts proof uses,
// unchanged.
//
// The public numbers, in this order: total, labels, root, profileId, labelHash, madeFor.

// A profile id's number in a list: its lowest 252 bits. Num2Bits_strict, not Num2Bits(254), so the
// id has one spelling in bits: about a third of numbers below the field also have a 254-bit
// spelling of themselves plus the field's order, whose lowest bits a prover could otherwise pick to
// land on another leaf.
template ListNumber() {
    signal input id;
    signal output out;

    signal bits[254] <== Num2Bits_strict()(id);
    component number = Bits2Num(252);
    for (var i = 0; i < 252; i++) {
        number.in[i] <== bits[i];
    }
    out <== number.out;
}

template Reports(S, DEPTH) {
    // Public.
    signal input labels;                    // Poseidon of the slots' label hashes, 0 for a blank slot
    signal input root;                      // the list's root, as the index signed it
    signal input profileId;                 // the profile this is shown on: its profile id, as a number
    signal input labelHash;                 // its label's hash
    signal input madeFor;                   // its folder's hash
    signal output total;                    // the slots' counts, added up
    // Private.
    signal input secret;                    // the proof secret
    signal input slotLabels[S];             // each slot's label hash, 0 when blank
    signal input leafNumbers[S], leafNexts[S], leafReports[S];  // each slot's leaf
    signal input pathIndices[S], pathSiblings[S][DEPTH];        // and its path

    // 1. The slots walk the labels the reader names, in order.
    signal walked <== Poseidon(S)(slotLabels);
    labels === walked;

    // Each `var` below names an anonymous component's output: a signal, constrained as any other.
    signal listedReports[S], counted[S];
    var sum = 0;
    for (var i = 0; i < S; i++) {
        // 2. The person's own profile id under this slot's label, and its number in the list.
        var id = Poseidon(2)([secret, slotLabels[i]]);
        var number = ListNumber()(id);

        // 3. The slot's leaf is a line of the list: in the tree under `root`, by DEPTH steps.
        var leaf = Poseidon(3)([leafNumbers[i], leafNexts[i], leafReports[i]]);
        var leafRoot = BinaryMerkleRoot(DEPTH)(leaf, DEPTH, pathIndices[i], pathSiblings[i]);
        leafRoot === root;

        // 4. It answers for that number: its number is at or below it, and its next above.
        var atOrBelow = LessEqThan(252)([leafNumbers[i], number]);
        atOrBelow === 1;
        var below = LessThan(252)([number, leafNexts[i]]);
        below === 1;

        // 5. It counts the line's reports when the line is the profile's own and the slot is not
        // blank, and 0 otherwise.
        var listed = IsEqual()([leafNumbers[i], number]);
        var blank = IsZero()(slotLabels[i]);
        listedReports[i] <== listed * leafReports[i];
        counted[i] <== listedReports[i] * (1 - blank);
        sum += counted[i];
    }

    // 6. The total.
    total <== sum;

    // 7. The profile this is shown on is the person's own: its id comes from the same secret.
    signal profile <== Poseidon(2)([secret, labelHash]);
    profileId === profile;

    // 8. What it was made for, tied into the proof. Nothing else takes it, so it is squared in a
    // constraint of its own: the proof then holds for one madeFor only, whichever tool made the setup.
    signal madeForSquared <== madeFor * madeFor;
}

// 4 labels a proof: measured against 8, it stays close to verifiers' facts proof in its proving key
// and its memory, where 8 doubles the key (../../README.md, What one proof costs).
component main {public [labels, root, profileId, labelHash, madeFor]} = Reports(4, 20);
