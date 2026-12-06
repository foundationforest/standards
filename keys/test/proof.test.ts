// The main key proof: made with the committed setup for the vectors' seed, checked, and refused
// for any other id, proof number, text or main key. The circuit works out SHA-256 and Poseidon
// itself (circomlib's), so a proof that checks is also a second working-out of the id and the
// proof number.

import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { after, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { hex } from '@scure/base'
import { groth16 } from 'snarkjs'
import { BN254_R, checkMainKeyProof, fingerprintOf, mainKey, mainKeyProof, profileId, profileIdBytes, proofSecret, textHash } from '../src/index.ts'
import { MAIN_KEY_VERIFICATION_KEY } from '../src/verification-key.ts'

const here = dirname(fileURLToPath(import.meta.url))
const artifacts = { wasm: join(here, '../proof/setup/main-key.wasm'), zkey: join(here, '../proof/setup/main-key.zkey') }
const committed = JSON.parse(readFileSync(join(here, '../proof/setup/verification-key.json'), 'utf8'))
const vectors = JSON.parse(readFileSync(join(here, 'vectors.json'), 'utf8'))
const seed = hex.decode(vectors.seed)
const [tutor, student, profilesFolder] = vectors.profiles
const BN254_P = 21888242871839275222246405745257275088696311157297823662689037894645226208583n

// snarkjs keeps its BN254 curve, and the curve's worker threads, alive in a global of
// ffjavascript's: stopping them lets this file's process end, so every result is reported.
after(() => (globalThis as { curve_bn128?: { terminate(): Promise<void> } }).curve_bn128?.terminate())

const made = await mainKeyProof(seed, tutor.label, hex.decode(tutor.mainPublicKey), artifacts)

test('the verification key in the library is the committed one', () => {
  assert.deepEqual(MAIN_KEY_VERIFICATION_KEY, committed)
  assert.equal(committed.nPublic, 6)
})

test('a main key proof shows the id, the proof number, the text hash and the fingerprint, and checks', async () => {
  assert.equal(made.id, tutor.id)
  assert.equal(made.id, await profileId(seed, tutor.label))
  assert.equal(made.proofNumber.toString(), tutor.proofNumber)
  assert.equal(hex.encode(made.textHash), tutor.textHash)
  assert.deepEqual(made.textHash, textHash(`forest/profile/${tutor.label}`))
  assert.equal(hex.encode(made.fingerprint), tutor.fingerprint)
  assert.deepEqual(made.fingerprint, fingerprintOf((await mainKey(seed, tutor.label)).publicKey))
  assert.equal(made.proof.length, 256)
  assert.equal(await checkMainKeyProof(made), true)
  // Nothing of the proof secret is in what is shown.
  const secret = hex.encode(await proofSecret(seed))
  assert.ok(!hex.encode(made.proof).includes(secret) && !JSON.stringify(vectors.mainKeyProof).includes(BigInt('0x' + secret).toString()))
})

test("the proof's public numbers, in the circuit's order, checked by snarkjs with the committed key", async () => {
  // 256 bytes back to the three points as snarkjs writes them: each G2 pair's imaginary part first.
  const n = Array.from({ length: 8 }, (_, i) => BigInt('0x' + hex.encode(made.proof.subarray(i * 32, i * 32 + 32))).toString())
  const proof = { pi_a: [n[0], n[1], '1'], pi_b: [[n[3], n[2]], [n[5], n[4]], ['1', '0']], pi_c: [n[6], n[7], '1'], protocol: 'groth16', curve: 'bn128' }
  assert.equal(await groth16.verify(committed, vectors.mainKeyProof.publicNumbers, proof), true)
  const [idHigh, idLow] = vectors.mainKeyProof.publicNumbers
  assert.equal((BigInt(idHigh) << 128n) | BigInt(idLow), BigInt('0x' + hex.encode(profileIdBytes(tutor.id))), 'the id as two 16-byte numbers')
})

test('a proof made for one main key fails for any other', async () => {
  const other = hex.decode(student.fingerprint)
  assert.equal(await checkMainKeyProof({ ...made, fingerprint: other }), false)
  // Both of the fingerprint's two numbers are part of the proof.
  assert.equal(await checkMainKeyProof({ ...made, fingerprint: Uint8Array.from([...made.fingerprint.subarray(0, 16), ...other.subarray(16)]) }), false)
  assert.equal(await checkMainKeyProof({ ...made, fingerprint: Uint8Array.from([...other.subarray(0, 16), ...made.fingerprint.subarray(16)]) }), false)
  const oneBit = made.fingerprint.slice()
  oneBit[31]! ^= 1
  assert.equal(await checkMainKeyProof({ ...made, fingerprint: oneBit }), false)
})

test('a proof fails for another id, proof number or text', async () => {
  assert.equal(await checkMainKeyProof({ ...made, id: student.id }), false)
  assert.equal(await checkMainKeyProof({ ...made, proofNumber: BigInt(student.proofNumber) }), false)
  assert.equal(await checkMainKeyProof({ ...made, proofNumber: made.proofNumber + 1n }), false)
  assert.equal(await checkMainKeyProof({ ...made, textHash: hex.decode(student.textHash) }), false)
  const changed = made.proof.slice()
  changed[40]! ^= 1
  assert.equal(await checkMainKeyProof({ ...made, proof: changed }), false)
})

test('a value has one spelling: a number or a coordinate with the modulus added is refused', async () => {
  assert.equal(await checkMainKeyProof({ ...made, proofNumber: made.proofNumber + BN254_R }), false)
  assert.equal(await checkMainKeyProof({ ...made, proofNumber: -1n }), false)
  const raised = made.proof.slice()
  const x = BigInt('0x' + hex.encode(raised.subarray(0, 32))) + BN254_P
  if (x < 1n << 256n) {
    raised.set(hex.decode(x.toString(16).padStart(64, '0')), 0)
    assert.equal(await checkMainKeyProof({ ...made, proof: raised }), false)
  }
  assert.equal(await checkMainKeyProof({ ...made, proof: made.proof.subarray(1) }), false)
  assert.equal(await checkMainKeyProof({ ...made, textHash: made.textHash.subarray(1) }), false)
  assert.equal(await checkMainKeyProof({ ...made, fingerprint: made.fingerprint.subarray(1) }), false)
  assert.equal(await checkMainKeyProof({ ...made, id: made.id.slice(1) }), false)
  assert.equal(await checkMainKeyProof({ ...made, id: 'not base58: 0OIl' }), false)
})

test('no proof can be made for an id or a proof number the secret does not give', async () => {
  const [idHigh, idLow, proofNumber, hash, fingerprintHigh, fingerprintLow] = vectors.mainKeyProof.publicNumbers
  const secret = BigInt('0x' + vectors.proofSecret).toString()
  const good = { secret, idHigh, idLow, proofNumber, textHash: hash, fingerprintHigh, fingerprintLow }
  await assert.rejects(groth16.fullProve({ ...good, idLow: (BigInt(idLow) ^ 1n).toString() }, artifacts.wasm, artifacts.zkey), /Assert Failed/)
  await assert.rejects(groth16.fullProve({ ...good, idHigh: (BigInt(idHigh) ^ 1n).toString() }, artifacts.wasm, artifacts.zkey), /Assert Failed/)
  await assert.rejects(groth16.fullProve({ ...good, proofNumber: (BigInt(proofNumber) + 1n).toString() }, artifacts.wasm, artifacts.zkey), /Assert Failed/)
  await assert.rejects(groth16.fullProve({ ...good, secret: (BigInt(secret) + 1n).toString() }, artifacts.wasm, artifacts.zkey), /Assert Failed/)
  // A secret of more than 31 bytes, or a text hash of more than 24, is not one.
  await assert.rejects(groth16.fullProve({ ...good, secret: (BigInt(secret) + (1n << 248n)).toString() }, artifacts.wasm, artifacts.zkey), /Assert Failed/)
  await assert.rejects(groth16.fullProve({ ...good, textHash: (BigInt(hash) + (1n << 192n)).toString() }, artifacts.wasm, artifacts.zkey), /Assert Failed/)
})

test('the proof names whatever key it is given, and the Profiles folder has one too', async () => {
  // What the proof cannot say is that the main key came from the seed.
  const any = new Uint8Array(64).fill(9)
  const named = await mainKeyProof(seed, profilesFolder.label, any, artifacts)
  assert.equal(named.id, profilesFolder.id)
  assert.deepEqual(named.fingerprint, fingerprintOf(any))
  assert.equal(await checkMainKeyProof(named), true)
  await assert.rejects(mainKeyProof(seed, tutor.label, new Uint8Array(63), artifacts), /64 bytes/)
})
