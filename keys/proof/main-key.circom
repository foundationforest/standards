pragma circom 2.2.3;

include "sha256/sha256.circom";
include "poseidon.circom";
include "bitify.circom";

// The main key proof (../README.md, The main key proof): "I know the proof secret behind this
// profile id, this is its proof number, and this is the main key I name for it."
//
// A number here is a number of the proof's field, BN254's. A 32-byte value does not fit one, so
// the id and the fingerprint each go in as two: their first 16 bytes and their last 16, each read
// big-endian. The public numbers, in this order: idHigh, idLow, proofNumber, textHash,
// fingerprintHigh, fingerprintLow.
template MainKey() {
    // Public.
    signal input idHigh;           // the profile id's first 16 bytes
    signal input idLow;            // and its last 16
    signal input proofNumber;      // Poseidon(secret, textHash)
    signal input textHash;         // the text's hash, 24 bytes: the first 24 of its SHA-256
    signal input fingerprintHigh;  // the main key's fingerprint, its first 16 bytes
    signal input fingerprintLow;   // and its last 16
    // Private.
    signal input secret;           // the proof secret, 31 bytes

    // Each as its bytes: 31 for the secret, 24 for the text's hash. Num2Bits writes the lowest bit
    // first, and SHA-256 reads the highest first.
    component secretBits = Num2Bits(248);
    secretBits.in <== secret;
    component textBits = Num2Bits(192);
    textBits.in <== textHash;

    // 1. The id is the SHA-256 of the two, 55 bytes: one block.
    component sha = Sha256(440);
    for (var i = 0; i < 248; i++) sha.in[i] <== secretBits.out[247 - i];
    for (var i = 0; i < 192; i++) sha.in[248 + i] <== textBits.out[191 - i];
    component high = Bits2Num(128);
    component low = Bits2Num(128);
    for (var i = 0; i < 128; i++) {
        high.in[i] <== sha.out[127 - i];
        low.in[i] <== sha.out[255 - i];
    }
    idHigh === high.out;
    idLow === low.out;

    // 2. The proof number is the Poseidon of the same two.
    component number = Poseidon(2);
    number.inputs[0] <== secret;
    number.inputs[1] <== textHash;
    proofNumber === number.out;

    // 3. The fingerprint is part of the proof: a proof made for one main key fails for any other.
    // Nothing above uses it, so each half is squared, which puts it in a constraint of its own.
    signal fingerprintHighSquared <== fingerprintHigh * fingerprintHigh;
    signal fingerprintLowSquared <== fingerprintLow * fingerprintLow;
}

component main {public [idHigh, idLow, proofNumber, textHash, fingerprintHigh, fingerprintLow]} = MainKey();
