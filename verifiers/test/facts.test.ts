// The facts proof, end to end: two facts from the facts list beside keys/'s test person's
// signature, shown from their profile tutoring/tutor to one reader at one time, checked with the
// profile id the sender's folder states; and every way a proof must fail.

import assert from 'node:assert/strict'
import { after, test } from 'node:test'
import { groth16 } from 'snarkjs'
import { readFields } from '../src/signature.ts'
import { secretNumber } from '../src/verification.ts'
import { factsInput } from '../src/facts.ts'
import { textNumber } from '../src/list.ts'
import { FACTS_VERSION, checkFactsProof, factsProof, madeForOf, type FactsProofBody } from '../src/index.ts'
import { profileId } from '@foundationforest/keys'
import { FACTS, LABEL, LIST, NO_WITNESS, OTHER_LABEL, PROFILE_ID, PROFILE_NUMBER, SEED, SIGNATURE, THEIR_SEED, THEIR_SIGNATURE, T0, folderOf, stopCurve, verifier } from './fixtures.ts'

after(stopCurve)

const READER = 'the reader, as it knows itself'
const SHOW = [LIST[0]!, LIST[1]!].map(({ name, value }) => ({ name, value }))
const made = await factsProof({ seed: SEED, signature: SIGNATURE, label: LABEL, show: SHOW, time: T0, to: READER, artifacts: FACTS })
const { shown } = await (await folderOf(SEED, LABEL)).read()
const good = { body: made, profileId: shown.profileId, label: shown.label, to: READER, oldest: T0 - 600_000 }
const inner = made.factsProof
const withProof = (changed: Partial<FactsProofBody['factsProof']>): FactsProofBody => ({ factsProof: { ...inner, ...changed } })

/** The circuit's input, straight through snarkjs, past every check the library makes first. */
const inputOf = async (show = SHOW, seed = SEED, signature = SIGNATURE) =>
  factsInput(await secretNumber(seed), readFields(signature, true), { label: LABEL, number: PROFILE_NUMBER, show, time: T0, to: READER }).input as Record<string, unknown> & { shown: bigint[][]; match: bigint }
const prove = (input: Record<string, unknown>) => groth16.fullProve(input, FACTS.wasm, FACTS.zkey)

test('a facts proof shows the facts asked for, for the reader and the time it was made for, and holds', async () => {
  assert.deepEqual(Object.keys(made), ['factsProof'])
  assert.deepEqual(Object.keys(inner).sort(), ['key', 'match', 'name', 'proof', 'shown', 'time', 'to', 'version'])
  assert.equal(inner.key, verifier.key)
  assert.equal(inner.version, FACTS_VERSION)
  assert.deepEqual(inner.shown, SHOW)
  assert.deepEqual(await checkFactsProof(good), inner)
  // It names no folder or profile, and nothing of the facts it does not show.
  const text = JSON.stringify(made)
  for (const hidden of [PROFILE_ID, String(PROFILE_NUMBER), LABEL, LIST[2]!.value, ...LIST.map((f) => f.salt)]) assert.ok(!text.includes(hidden), hidden)
})

test('the match number is the same for one signature, one profile and one made for, and differs for any other', async () => {
  const again = await factsProof({ seed: SEED, signature: SIGNATURE, label: LABEL, show: [SHOW[1]!], time: T0, to: READER, artifacts: FACTS })
  assert.equal(again.factsProof.match, inner.match, 'other facts, the same match number')
  assert.notEqual(again.factsProof.proof, inner.proof)
  const other = async (label: string, time: number, to: string) => (await factsInput(await secretNumber(SEED), readFields(SIGNATURE, true), { label, number: PROFILE_NUMBER, show: SHOW, time, to })).input.match
  assert.notEqual(await other(OTHER_LABEL, T0, READER), BigInt(inner.match), 'another profile')
  assert.notEqual(await other(LABEL, T0 + 1, READER), BigInt(inner.match), 'another time')
  assert.notEqual(await other(LABEL, T0, 'someone else'), BigInt(inner.match), 'another reader')
})

test('it fails for another reader, another time, a time older than the reader accepts, or a changed match number', async () => {
  assert.equal(await checkFactsProof({ ...good, to: 'someone else' }), null, 'another reader')
  assert.equal(await checkFactsProof({ ...good, body: withProof({ to: 'someone else' }) }), null, 'made for another reader, said to be for this one')
  assert.equal(await checkFactsProof({ ...good, body: withProof({ time: T0 + 1 }) }), null, 'another time')
  assert.equal(await checkFactsProof({ ...good, oldest: T0 + 1 }), null, 'older than the reader accepts')
  assert.equal(await checkFactsProof({ ...good, body: withProof({ match: String(BigInt(inner.match) + 1n) }) }), null, 'a changed match number')
})

test('it fails for a fact the list does not hold, or a changed fact', async () => {
  await assert.rejects(factsProof({ seed: SEED, signature: SIGNATURE, label: LABEL, show: [{ name: 'given name', value: 'Eva' }], time: T0, to: READER, artifacts: FACTS }), /holds no fact/)
  assert.equal(await checkFactsProof({ ...good, body: withProof({ shown: [{ name: 'given name', value: 'Eva' }, SHOW[1]!] }) }), null, 'a changed value')
  assert.equal(await checkFactsProof({ ...good, body: withProof({ shown: [SHOW[1]!, SHOW[0]!] }) }), null, 'the slots swapped')
  assert.equal(await checkFactsProof({ ...good, body: withProof({ shown: [SHOW[0]!] }) }), null, 'a fact left out')
  // Straight to the circuit: a made-up fact with its own salt in a slot, or a slot blank by name
  // but with a value: no witness.
  const input = await inputOf()
  const fake = [textNumber('given name', ''), textNumber('Eva', '')]
  await assert.rejects(prove({ ...input, shown: [fake, ...input.shown.slice(1)] }), NO_WITNESS)
  const blanked = input.shown.map((s, i) => (i === 7 ? [0n, 5n] : s))
  await assert.rejects(prove({ ...input, shown: blanked }), NO_WITNESS)
})

test('it fails for another profile, or another proof secret', async () => {
  assert.equal(await checkFactsProof({ ...good, label: OTHER_LABEL }), null, 'another label')
  assert.equal(await checkFactsProof({ ...good, profileId: await profileId(SEED, OTHER_LABEL) }), null, 'another profile id')
  await assert.rejects(factsProof({ seed: THEIR_SEED, signature: SIGNATURE, label: LABEL, show: SHOW, time: T0, to: READER, artifacts: FACTS }), /not for this proof secret/)
  await assert.rejects(prove(await inputOf(SHOW, THEIR_SEED, SIGNATURE)), NO_WITNESS)
  const theirs = await factsProof({ seed: THEIR_SEED, signature: THEIR_SIGNATURE, label: LABEL, show: SHOW, time: T0, to: READER, artifacts: FACTS })
  assert.equal(await checkFactsProof({ ...good, body: theirs }), null, "someone else's proof, from my folder")
})

test('a version the reader does not know is its own answer, apart from a proof that does not hold', async () => {
  assert.deepEqual(await checkFactsProof({ ...good, body: withProof({ version: '2' }) }), { unknownVersion: '2' })
  assert.deepEqual(await checkFactsProof({ ...good, body: { factsProof: { version: 'next' } } }), { unknownVersion: 'next' })
  assert.equal(await checkFactsProof({ ...good, to: 'someone else' }), null)
  assert.equal(await checkFactsProof({ ...good, body: withProof({ version: 1 as unknown as string }) }), null, 'a version is text')
})

test('the body in any other spelling is refused, and a field the reader does not know is skipped', async () => {
  for (const [what, body] of [
    ['no factsProof', inner],
    ['a key in upper case', withProof({ key: inner.key.toUpperCase() })],
    ['a time in seconds as text', withProof({ time: String(T0 / 1000) as unknown as number })],
    ['a time with a fraction', withProof({ time: T0 + 0.5 })],
    ['a match number with a leading zero', withProof({ match: '0' + inner.match })],
    ['a match number as a number', withProof({ match: Number(inner.match) as unknown as string })],
    ['a shown fact with its salt', withProof({ shown: [{ ...SHOW[0]!, salt: LIST[0]!.salt } as { name: string; value: string }, SHOW[1]!] })],
    ['nine facts', withProof({ shown: Array(9).fill(SHOW[0]) })],
    ['a proof with padding', withProof({ proof: inner.proof + '=' })],
  ] as const) {
    assert.equal(await checkFactsProof({ ...good, body }), null, what)
  }
  assert.deepEqual(await checkFactsProof({ ...good, body: { factsProof: { ...inner, note: 'hi' }, text: 'and a message' } }), inner)
  assert.throws(() => madeForOf(-1, READER), /whole milliseconds/)
  assert.throws(() => madeForOf(T0, '\ud800'), /text/)
})
