pragma circom 2.2.3;

include "poseidon.circom";
include "eddsaposeidon.circom";

// The verification proof (../../README.md, The verification proof): "a verifier with this key
// signed, under this name, for the number my proof secret gives at that name, and this proof number
// is the one my proof secret gives for this label."
//
// The proof secret ties the two together inside the proof, and only Poseidon hashes of it leave:
// the person's number at the verifier, Poseidon(secret, nameHash), which the verifier signed and
// which stays private; and the proof number, Poseidon(secret, labelHash), which is public. The
// secret needs no bound: Poseidon gives the proof number from one secret only, the one the main key
// proof holds to 31 bytes.
//
// The verifier signs Poseidon(nameHash, number, facts) with its key on Baby Jubjub: circomlib's
// EdDSAPoseidonVerifier, unchanged. It refuses a key whose eighth multiple is the identity; a reader
// refuses any key outside the prime-order subgroup before it checks a proof.
//
// The public numbers, in this order: proofNumber, labelHash, keyX, keyY, nameHash.
template Verification() {
    // Public.
    signal input proofNumber;     // Poseidon(secret, labelHash): the profile, as its folder shows it
    signal input labelHash;       // the hash of forest/profile/<label>, 24 bytes, as a number
    signal input keyX, keyY;      // the verifier key, a point on Baby Jubjub
    signal input nameHash;        // the hash of forest/verifier/<name>, 24 bytes, as a number
    // Private.
    signal input secret;          // the proof secret, 31 bytes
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

    // The profile: its proof number, from the same secret.
    signal profile <== Poseidon(2)([secret, labelHash]);
    proofNumber === profile;
}

component main {public [proofNumber, labelHash, keyX, keyY, nameHash]} = Verification();
