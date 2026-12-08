// The facts proof (../README.md, The facts proof): "a verifier with this key signed, under this
// name, for the number my proof secret gives at that name; these facts are in what it signed; this
// profile id is the one my proof secret gives for this label; and I made this, from this folder, for
// this reader at this time." Groth16 on BN254; the circuit is proof/facts/facts.circom, Facts(8, 8).
//
// It is kept in no folder. The main way it travels is a message whose body is
//   { factsProof: { key, name, profileId, version, time, to, shown: [{ name, value }], match, proof } }
// No folder or label is in it: the reader takes the folder from the message, and the label from that
// folder's profile entry, as for a verification proof made for one reader.

import { profileId, profileIdNumber } from '@foundationforest/keys'
import { poseidon4 } from 'poseidon-lite/poseidon4'
import { FACTS_PROOF_KEY } from './facts-key.ts'
import { DEPTH, FACTS_SHOWN, type ShownFact, decimal, isObject, isText, textNumber } from './list.ts'
import { type Artifacts, holds, prove } from './proof.ts'
import { type Read, type VerifierSignature } from './signature.ts'
import { type UnknownVersion, folderFor, madeForOf, readMadeFor, secretNumber, signatureFor, verificationInput } from './verification.ts'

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
    /** The profile id it is from, in base58. */
    profileId: string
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
 * What the facts proof's circuit takes, and the public numbers it gives, in the circuit's order:
 * the verification proof's six, made for last among them, each slot's name and value, the match
 * number. Refuses a signature with no facts list, more than FACTS_SHOWN facts, and a fact the list
 * does not hold. Nothing else is checked: `factsProof` checks first; this is exported for tests that
 * drive the circuit themselves.
 */
export function factsInput(
  secret: bigint,
  read: Read,
  input: { label: string; number: bigint; show: ShownFact[]; madeFor: bigint },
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

  const { input: six, publicNumbers } = verificationInput(secret, read, input.label, input.number, input.madeFor)
  const match = poseidon4([secret, six.labelHash!, read.facts, input.madeFor])
  const shown = all.map((s) => s.shown)
  return {
    input: { ...six, shown, match, salts: all.map((s) => s.salt), pathIndices: all.map((s) => s.at), pathSiblings: all.map((s) => s.siblings) },
    publicNumbers: [...publicNumbers, ...shown.flat(), match],
  }
}

/**
 * Make a facts proof, on the device: up to FACTS_SHOWN facts from one signature's list, from one
 * profile's own folder, the one the seed gives for the label, made for one reader at one time.
 * Refuses a signature for another proof secret or name, one its key did not sign, one with no facts
 * list, a fact the list does not hold, and a time or reader in any other spelling, before proving
 * anything.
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
  const id = await profileId(input.seed, input.label)
  const madeFor = madeForOf(await folderFor(input.seed, input.label), { time: input.time, to: input.to })
  const { input: signals, publicNumbers } = factsInput(await secretNumber(input.seed), read, { label: input.label, number: profileIdNumber(id), show: input.show, madeFor })
  const proof = await prove(signals, publicNumbers, input.artifacts)
  return {
    factsProof: {
      key: read.json.key,
      name: read.json.name,
      profileId: id,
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
 * Does this facts proof hold from this folder, for this label, for this reader, made no earlier than
 * `oldest`: did its key sign the facts it shows, under its name, for the number the same proof
 * secret gives at that name? The folder is the one it came from, the main way the sender's in the
 * message that carried it; the label is what that folder's profile entry states; `to` is any text the
 * reader knows as itself, the main way the reader's folder id. Gives the proof when it holds, and the
 * reader then decides whether it trusts its key; `{ unknownVersion }` for a version this library does
 * not know; null for anything else.
 */
export async function checkFactsProof(input: {
  body: unknown
  folder: string
  label: string
  to: string
  oldest: number
}): Promise<FactsProofBody['factsProof'] | UnknownVersion | null> {
  try {
    const proof = isObject(input.body) ? input.body.factsProof : undefined
    if (!isObject(proof) || typeof proof.version !== 'string') return null
    if (proof.version !== FACTS_VERSION) return { unknownVersion: proof.version }
    const read = readMadeFor(proof, input)
    const { shown, match } = proof
    if (!Array.isArray(shown) || shown.length > FACTS_SHOWN) throw new Error(`shown is a list of up to ${FACTS_SHOWN} facts`)
    // A shown fact's own fields, name and value; any other field is skipped, as everywhere else.
    const facts = shown.map((fact: unknown) => {
      if (!isObject(fact) || !isText(fact.name) || !isText(fact.value)) throw new Error('a shown fact is { name, value }, each text')
      return { name: fact.name, value: fact.value }
    })
    const numbers = facts.flatMap(({ name, value }) => [textNumber(name, "a fact's name"), textNumber(value, "a fact's value")])
    const blanks = Array<bigint>(2 * (FACTS_SHOWN - facts.length)).fill(0n)
    const publicNumbers = [...read.numbers, read.madeFor, ...numbers, ...blanks, decimal(match, 'match')]
    if (!(await holds(FACTS_PROOF_KEY, publicNumbers, read.fields.proof))) return null
    const { key, name, profileId, version, time, to } = read.fields
    return { key, name, profileId, version, time, to, shown: facts, match: match as string, proof: read.fields.proof }
  } catch {
    return null
  }
}
