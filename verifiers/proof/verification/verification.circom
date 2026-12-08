pragma circom 2.2.3;

include "poseidon.circom";
include "eddsaposeidon.circom";

// The verification proof (../../README.md, The verification proof): "a verifier with this key
// signed, under this name, for the number my proof secret gives at that name; this profile id is
// the one my proof secret gives for this label; and I made this for what made for holds: my folder,
// or my folder, one reader and one time."
//
// The proof secret ties these together inside the proof, and only Poseidon hashes of it leave: the
// person's number at the verifier, Poseidon(secret, nameHash), which the verifier signed and which
// stays private; and the profile id, Poseidon(secret, labelHash), which is public. proofNumber is
// the profile id as a number, under the name facts.circom's committed bytes were made with.
//
// The secret needs no bound. Whatever number it is, nobody can find a second secret that gives the
// same number at a verifier or the same profile id: nobody can find two inputs Poseidon hashes alike.
// keys/ makes it 31 bytes so that it is a number a proof takes as it is; a secret made any other way
// gives its holder nothing more: one number to send to a verifier, and one profile id for each label.
//
// The verifier signs Poseidon(nameHash, number, facts) with its key on Baby Jubjub: circomlib's
// EdDSAPoseidonVerifier, unchanged. It refuses a key whose eighth multiple is the identity; a reader
// refuses any key outside the prime-order subgroup before it checks a proof.
//
// madeFor is a hash the reader works out itself, of the folder, or of the folder, the reader and the
// time. Nothing else here takes it, so it is squared in a constraint of its own: the proof then holds
// for one madeFor only, whichever tool made the setup.
//
// The public numbers, in this order: proofNumber, labelHash, keyX, keyY, nameHash, madeFor; the
// facts proof's first six.
template Verification() {
    // Public.
    signal input proofNumber;     // Poseidon(secret, labelHash): the profile id, as a number
    signal input labelHash;       // the hash of forest/profile/<label>, 24 bytes, as a number
    signal input keyX, keyY;      // the verifier key, a point on Baby Jubjub
    signal input nameHash;        // the hash of forest/verifier/<name>, 24 bytes, as a number
    signal input madeFor;         // what it was made for: the folder; or the folder, reader and time
    // Private.
    signal input secret;          // the proof secret
    signal input facts;           // the number the verifier signed as the person's facts
    signal input R8x, R8y, S;     // the verifier's signature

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

    // What it was made for, tied into the proof.
    signal madeForSquared <== madeFor * madeFor;
}

component main {public [proofNumber, labelHash, keyX, keyY, nameHash, madeFor]} = Verification();
