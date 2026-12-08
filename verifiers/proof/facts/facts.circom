pragma circom 2.2.3;

include "poseidon.circom";
include "eddsaposeidon.circom";
include "comparators.circom";
include "binary-merkle-root.circom";

// The facts proof (../../README.md, The facts proof): "a verifier with this key signed, under this
// name, for the number my proof secret gives at that name; these facts are in what it signed; this
// profile id is the one my proof secret gives for this label; and I made this, from this folder,
// for this reader at this time."
//
// The verification proof's statement, step for step as verification.circom has it, and on top of it
// the facts shown. The signed facts are the root of a tree of depth DEPTH over the facts list: a
// fact's leaf is Poseidon(name, value, salt), the name and the value each a text's hash as a number,
// and blank leaves are 0. Each slot shows one fact, publicly by its name and value, and proves
// privately, by its salt and its path, that its leaf is in that tree. A slot whose name is 0 is
// blank: nobody can find a text whose hash is 0.
//
// The match number is Poseidon(secret, labelHash, facts, madeFor): the same for every proof made
// from one signature, on one profile, for one made for, and different for any other. The secret is
// in it so that only the person can work it out: the verifier knows every facts number it signed,
// and could otherwise match a proof to its signature. The label's hash is in it so that two
// profiles never share one. Nobody can find a Poseidon of four that is a Poseidon of two or three,
// so it never passes for a profile id, a number at a verifier, or what a verifier signs. It also
// ties madeFor into the proof: the match number, public, is a hash of it.
//
// Poseidon, comparators and circomlib's EdDSA check are circomlib's; the path is zk-kit's
// binary-merkle-root 2.0.0, its length fixed at DEPTH.
//
// The public numbers, in this order: proofNumber, labelHash, keyX, keyY, nameHash, madeFor, shown,
// match: the verification proof's six first, as it has them.
template Facts(K, DEPTH) {
    // Public.
    signal input proofNumber;           // Poseidon(secret, labelHash): the profile id, as a number
    signal input labelHash;             // the hash of forest/profile/<label>
    signal input keyX, keyY;            // the verifier key, a point on Baby Jubjub
    signal input nameHash;              // the hash of forest/verifier/<name>
    signal input madeFor;               // the folder it is from, the reader it is for, and when
    signal input shown[K][2];           // each slot's fact: its name and its value; 0 and 0 if blank
    signal input match;                 // Poseidon(secret, labelHash, facts, madeFor)
    // Private.
    signal input secret;                // the proof secret
    signal input facts;                 // the signed facts: the root of the list's tree
    signal input R8x, R8y, S;           // the verifier's signature
    signal input salts[K];              // each shown fact's salt
    signal input pathIndices[K];        // each shown fact's place in the list
    signal input pathSiblings[K][DEPTH];

    // The person's number at this verifier.
    signal number <== Poseidon(2)([secret, nameHash]);

    // What the verifier signed, for that number, under its name.
    signal signed <== Poseidon(3)([nameHash, number, facts]);
    component check = EdDSAPoseidonVerifier();
    check.enabled <== 1;
    check.Ax <== keyX;
    check.Ay <== keyY;
    check.S <== S;
    check.R8x <== R8x;
    check.R8y <== R8y;
    check.M <== signed;

    // The profile: its profile id, from the same secret.
    signal profile <== Poseidon(2)([secret, labelHash]);
    proofNumber === profile;

    // Each slot: blank, with nothing in it, or a fact whose leaf is in the signed tree. The path is
    // always DEPTH steps long, so no node inside the tree passes for a leaf.
    for (var i = 0; i < K; i++) {
        var blank = IsZero()(shown[i][0]);
        blank * shown[i][1] === 0;
        var leaf = Poseidon(3)([shown[i][0], shown[i][1], salts[i]]);
        var root = BinaryMerkleRoot(DEPTH)(leaf, DEPTH, pathIndices[i], pathSiblings[i]);
        (1 - blank) * (root - facts) === 0;
    }

    // The match number, from what only the person knows.
    signal matched <== Poseidon(4)([secret, labelHash, facts, madeFor]);
    match === matched;
}

component main {public [proofNumber, labelHash, keyX, keyY, nameHash, madeFor, shown, match]} = Facts(8, 8);
