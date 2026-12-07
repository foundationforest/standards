// The facts proof (../README.md, The facts proof): "a verifier with this key signed, under this
// name, for the number my proof secret gives at that name; these facts are in what it signed; this
// proof number is the one my proof secret gives for this label; and I made this for this reader at
// this time." Groth16 on BN254; the circuit is proof/facts/facts.circom, Facts(8, 8).
//
// It is kept in no folder. The main way it travels is a message whose body is
//   { factsProof: { key, name, version, time, to, shown: [{ name, value }], match, proof } }
// No folder or profile is in it: the reader takes the proof number and label from the sender's
// folder (hosts/'s profileOf).

import { BN254_R, TEXT, proofNumber, type Artifacts } from '@foundationforest/keys'
import { poseidon4 } from 'poseidon-lite/poseidon4'
import { FACTS_PROOF_KEY } from './facts-key.ts'
import { pointOf } from './key.ts'
import { DEPTH, FACTS_SHOWN, type ShownFact, decimal, isObject, isText, textNumber } from './list.ts'
import { holds, isProof, prove } from './proof.ts'
import { type Read, type VerifierSignature, hashNumber } from './signature.ts'
import { type UnknownVersion, secretNumber, signatureFor, verificationInput } from './verification.ts'

/**
 * The name of the circuit and the setup this library proves and checks with: the setup recorded in
 * proof/facts/setup/setup.json. A new setup is a new name.
 */
export const FACTS_VERSION = '1'

/** A facts proof as it travels, the main way as a message's body. */
export type FactsProofBody = {
  factsProof: {
    /** The verifier key that signed. */
    key: string
    /** The verifier's name, as it signed under it. */
    name: string
    /** The name of the circuit and setup it was made with. */
    version: string
    /** When it was made, in whole milliseconds since 1970: the maker's word. */
    time: number
    /** Whom it was made for: any text the reader knows as itself. */
    to: string
    /** The facts it shows, in its slots' order. */
    shown: ShownFact[]
    /** The match number, in decimal text. */
    match: string
    /** The proof's 256 bytes in base64url without padding. */
    proof: string
  }
}

/**
 * Whom a proof is made for, and when, as one number: keys/'s textHash of the canonical JSON of
 * `{ time, to }`, read as a number. The time is in whole milliseconds since 1970, the maker's own;
 * `to` is any text the reader knows as itself; the main way is the reader's folder id.
 */
export function madeForOf(time: number, to: string): bigint {
  if (!Number.isSafeInteger(time) || time < 0) throw new RangeError('a time is whole milliseconds, 0 to 2^53 - 1')
  if (!isText(to)) throw new Error('to is text')
  // RFC 8785 for this one shape: its two keys in order, the time's digits, and `to` as
  // JSON.stringify writes a well-formed text, which is RFC 8785's own way.
  return hashNumber(JSON.stringify({ time, to }))
}

/**
 * What the facts proof's circuit takes, and the public numbers it gives, in the circuit's order:
 * the verification proof's five, made for, each slot's name and value, the match number. Refuses
 * a signature with no facts list, more than FACTS_SHOWN facts, and a fact the list does not hold.
 * Nothing else is checked: `factsProof` checks first; this is exported for tests that drive the
 * circuit themselves.
 */
export function factsInput(
  secret: bigint,
  read: Read,
  input: { label: string; number: bigint; show: ShownFact[]; time: number; to: string },
): { input: Record<string, unknown>; publicNumbers: bigint[] } {
  const { show } = input
  const list = read.json.factList
  if (!list || !read.levels) throw new Error('this signature has no facts list beside it')
  if (!Array.isArray(show) || show.length > FACTS_SHOWN) throw new RangeError(`up to ${FACTS_SHOWN} facts`)
  const levels = read.levels
  const slots = show.map((fact) => {
    const at = list.findIndex((held) => held.name === fact.name && held.value === fact.value)
    if (at < 0) throw new Error(`the facts list holds no fact ${JSON.stringify(fact.name)} with that value`)
    return {
      shown: [textNumber(list[at]!.name, "a fact's name"), textNumber(list[at]!.value, "a fact's value")],
      salt: BigInt(list[at]!.salt),
      at,
      siblings: levels.slice(0, DEPTH).map((level, d) => level[(at >> d) ^ 1]!),
    }
  })
  // A blank slot shows 0 and 0; its salt and path are read by nothing.
  const blank = { shown: [0n, 0n], salt: 0n, at: 0, siblings: Array<bigint>(DEPTH).fill(0n) }
  const all = [...slots, ...Array(FACTS_SHOWN - slots.length).fill(blank)] as typeof slots

  const { input: five, publicNumbers } = verificationInput(secret, read, input.label, input.number)
  const madeFor = madeForOf(input.time, input.to)
  const match = poseidon4([secret, five.labelHash!, read.facts, madeFor])
  const shown = all.map((s) => s.shown)
  return {
    input: { ...five, madeFor, shown, match, salts: all.map((s) => s.salt), pathIndices: all.map((s) => s.at), pathSiblings: all.map((s) => s.siblings) },
    publicNumbers: [...publicNumbers, madeFor, ...shown.flat(), match],
  }
}

/**
 * Make a facts proof, on the device: up to FACTS_SHOWN facts from one signature's list, from one
 * profile, made for one reader at one time. Refuses a signature for another proof secret or name,
 * one its key did not sign, one with no facts list, and a fact the list does not hold, before
 * proving anything.
 */
export async function factsProof(input: {
  seed: Uint8Array
  signature: VerifierSignature
  label: string
  show: ShownFact[]
  time: number
  to: string
  artifacts: Artifacts
}): Promise<FactsProofBody> {
  const read = await signatureFor(input.seed, input.signature)
  const number = await proofNumber(input.seed, input.label)
  const { input: signals, publicNumbers } = factsInput(await secretNumber(input.seed), read, { ...input, number })
  const proof = await prove(signals, publicNumbers, input.artifacts)
  return {
    factsProof: {
      key: read.json.key,
      name: read.json.name,
      version: FACTS_VERSION,
      time: input.time,
      to: input.to,
      shown: input.show.map(({ name, value }) => ({ name, value })),
      match: String(publicNumbers[publicNumbers.length - 1]),
      proof,
    },
  }
}

/**
 * Does this facts proof hold, for the profile with this proof number and label, for this reader,
 * made no earlier than `oldest`: did its key sign the facts it shows, under its name, for the number
 * the same proof secret gives at that name? The proof number and label are what the sender's folder
 * shows (hosts/'s profileOf); `to` is any text the reader knows as itself; the main way is the
 * reader's folder id. Gives the proof when it holds, and the reader then decides whether it trusts
 * its key; `{ unknownVersion }` for a version this library does not know; null for anything else.
 */
export async function checkFactsProof(input: {
  body: unknown
  proofNumber: bigint
  label: string
  to: string
  oldest: number
}): Promise<FactsProofBody['factsProof'] | UnknownVersion | null> {
  try {
    const { body, proofNumber: number, label, to, oldest } = input
    const proof = isObject(body) ? body.factsProof : undefined
    if (!isObject(proof) || typeof proof.version !== 'string') return null
    if (proof.version !== FACTS_VERSION) return { unknownVersion: proof.version }
    const read = readFactsProof(proof)
    if (read.to !== to || !Number.isSafeInteger(oldest) || read.time < oldest || !isText(label)) return null
    if (typeof number !== 'bigint' || number < 0n || number >= BN254_R) return null
    const point = pointOf(read.key)
    const shown = read.shown.flatMap(({ name, value }) => [textNumber(name, "a fact's name"), textNumber(value, "a fact's value")])
    const blanks = Array<bigint>(2 * (FACTS_SHOWN - read.shown.length)).fill(0n)
    const publicNumbers = [number, hashNumber(TEXT.profile(label)), point[0], point[1], hashNumber(TEXT.verifier(read.name)), madeForOf(read.time, to), ...shown, ...blanks, BigInt(read.match)]
    return (await holds(FACTS_PROOF_KEY, publicNumbers, read.proof)) ? read : null
  } catch {
    return null
  }
}

/** A facts proof's fields, each in its one spelling; any other field is skipped. Throws otherwise. */
function readFactsProof(value: { [key: string]: unknown }): FactsProofBody['factsProof'] {
  const { key, name, version, time, to, shown, match, proof } = value
  pointOf(key)
  if (!isText(name) || !isText(to) || typeof version !== 'string') throw new Error('name, version and to are text')
  madeForOf(time as number, to) // refuses a time that is not whole milliseconds, 0 to 2^53 - 1
  if (!Array.isArray(shown) || shown.length > FACTS_SHOWN) throw new Error(`shown is a list of up to ${FACTS_SHOWN} facts`)
  const facts = shown.map((fact: unknown) => {
    if (!isObject(fact) || Object.keys(fact).sort().join() !== 'name,value' || !isText(fact.name) || !isText(fact.value)) throw new Error('a shown fact is { name, value }, each text')
    return { name: fact.name, value: fact.value }
  })
  decimal(match, 'match')
  if (!isProof(proof)) throw new Error('proof is its 256 bytes in base64url')
  return { key: key as string, name, version, time: time as number, to, shown: facts, match: match as string, proof: proof as string }
}
