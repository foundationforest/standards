pragma circom 2.2.3;

include "poseidon.circom";
include "comparators.circom";
include "bitify.circom";
include "binary-merkle-root.circom";

// The trust proof (../../README.md, The trust proof): "my profile under this label is on this
// index's trust list with these numbers; and the profile this is shown on is another of mine, and I
// made this for its folder."
//
// What is public, and who works it out: the reader takes `root` from the index's signing, which the
// proof's entry carries, and `numbers` and the label they are copied from, as `fromHash`, from the
// entry; `profileId` from a verification proof it trusts, `labelHash` the hash of the label the
// folder's profile entry states, and `madeFor` the hash of that folder (verifiers' madeForOf). All
// else is private: which profile the numbers come from, above all.
//
// Why the numbers are the person's own, and land only on another of their profiles:
//   - One proof secret stands behind both profiles: `profileId` must be Poseidon(secret,
//     labelHash), and nobody can find a second secret that gives the same profile id, so the secret
//     is the one behind the profile this is shown on. The profile the numbers come from is
//     Poseidon(secret, fromHash): the person's own profile under that label. Nobody picks it.
//   - The index's list is a tree of depth DEPTH, every leaf Poseidon(number, next, numbers…), one
//     line for each number, with 0s as padding. The leaf here is built from the profile's own
//     number, so it is that profile's line, and it must be in the tree under `root` by a path of
//     exactly DEPTH steps: a line the index wrote, its numbers copied as the index wrote them.
//     Nothing is averaged or rounded here: what they mean is the index's.
//   - A profile id takes 254 bits, and a list sorts by its number, its lowest 252 bits, as the
//     reports proof compares them (ListNumber). This proof compares nothing, but builds the leaf the
//     same way, so both lists are one shape. Two profile ids with one number would share a line: an
//     app refuses such a list.
//   - The two labels differ, so the two profiles do: the numbers never land on the profile they
//     came from.
//
// What the circuit trusts the index for: a list built right, with no number twice and its numbers
// below 2^32, which a reader checks of the public ones. A list built otherwise is the index's to
// answer for, as its numbers are.
//
// The root is never 0: it is the last of DEPTH Poseidon hashes, and nobody can find a Poseidon
// input that hashes to 0. zk-kit's BinaryMerkleRoot answers 0 only for a path longer than its
// MAX_DEPTH, and every path here is exactly DEPTH long.
//
// Poseidon, the bits and the comparison are circomlib's, and the path is zk-kit's
// binary-merkle-root 2.0.0, its length fixed at DEPTH: the pieces verifiers' facts proof uses,
// unchanged.
//
// The public numbers, in this order: numbers, fromHash, root, profileId, labelHash, madeFor.

// A profile id's number in a list: its lowest 252 bits. Num2Bits_strict, not Num2Bits(254), so the
// id has one spelling in bits: about a third of numbers below the field also have a 254-bit
// spelling of themselves plus the field's order, whose lowest bits a prover could otherwise pick to
// land on another line.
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

template Trust(N, DEPTH) {
    // Public.
    signal input numbers[N];        // the numbers the list holds for the profile they come from
    signal input fromHash;          // the hash of that profile's label
    signal input root;              // the list's root, as the index signed it
    signal input profileId;         // the profile this is shown on: its profile id, as a number
    signal input labelHash;         // its label's hash
    signal input madeFor;           // its folder's hash
    // Private.
    signal input secret;            // the proof secret
    signal input next;              // the line's next number
    signal input pathIndex, pathSiblings[DEPTH];

    // 1. The person's own profile id under the label the numbers come from, and its number.
    signal from <== Poseidon(2)([secret, fromHash]);
    signal number <== ListNumber()(from);

    // 2. That profile's line, with these numbers, is in the tree under `root`, by DEPTH steps.
    var inputs[N + 2];
    inputs[0] = number;
    inputs[1] = next;
    for (var i = 0; i < N; i++) {
        inputs[i + 2] = numbers[i];
    }
    signal leaf <== Poseidon(N + 2)(inputs);
    signal leafRoot <== BinaryMerkleRoot(DEPTH)(leaf, DEPTH, pathIndex, pathSiblings);
    leafRoot === root;

    // 3. Two labels, so two profiles: the numbers land on another profile than their own.
    signal same <== IsEqual()([fromHash, labelHash]);
    same === 0;

    // 4. The profile this is shown on is the person's own: its id comes from the same secret.
    signal profile <== Poseidon(2)([secret, labelHash]);
    profileId === profile;

    // 5. What it was made for, tied into the proof. Nothing else takes it, so it is squared in a
    // constraint of its own: the proof then holds for one madeFor only, whichever tool made the setup.
    signal madeForSquared <== madeFor * madeFor;
}

component main {public [numbers, fromHash, root, profileId, labelHash, madeFor]} = Trust(3, 20);
