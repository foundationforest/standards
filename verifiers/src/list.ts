// The facts list (../README.md, The facts list): the recipe that makes the number a verifier signs
// as a person's facts from a list of facts. A fact is a name, a value and a salt; its leaf is
// Poseidon(name's number, value's number, salt), a text's number being keys/'s textHash of it read
// big-endian, with nothing joined. The list's leaves, in order, then 0s, fill the FACTS_LISTED
// leaves of a tree whose every node is Poseidon(left, right); its root is the facts number. A
// verifier may sign any other number as facts, and then none of it can be shown.

import { BN254_R, textHash } from '@foundationforest/keys'
import { poseidon2 } from 'poseidon-lite/poseidon2'
import { poseidon3 } from 'poseidon-lite/poseidon3'

/** The tree's depth. */
export const DEPTH = 8
/** A list holds up to this many facts: the leaves of a tree of depth 8. */
export const FACTS_LISTED = 2 ** DEPTH
/** A facts proof shows up to this many facts. */
export const FACTS_SHOWN = 8

/**
 * One fact, as the list beside a signature holds it. The name and the value are text, named and
 * written as the verifier chooses; the salt is a random number below BN254's order, in decimal
 * text, which the verifier draws for each fact so that the facts number says nothing to someone who
 * can guess the rest of the list.
 */
export type Fact = { name: string; value: string; salt: string }

/** A fact as a proof shows it: its name and its value, never its salt. */
export type ShownFact = { name: string; value: string }

export const isObject = (value: unknown): value is { [key: string]: unknown } => value !== null && typeof value === 'object' && !Array.isArray(value)

/** Text with one UTF-8 spelling: one with a lone surrogate has none. */
export const isText = (value: unknown): value is string => typeof value === 'string' && new TextDecoder().decode(new TextEncoder().encode(value)) === value

/** A whole number below BN254's order, from its decimal text, in its one spelling. */
export function decimal(text: unknown, what: string): bigint {
  if (typeof text !== 'string' || !/^(0|[1-9][0-9]{0,76})$/.test(text) || BigInt(text) >= BN254_R) {
    throw new Error(`${what} is a whole number below BN254's order, in decimal text`)
  }
  return BigInt(text)
}

/** A text as a proof takes it: keys/'s textHash, read big-endian. Never 0 but by chance of 2^-192. */
export function textNumber(text: unknown, what: string): bigint {
  if (!isText(text)) throw new Error(`${what} is text`)
  return textHash(text).reduce((v, b) => (v << 8n) | BigInt(b), 0n)
}

/** A fact's leaf: Poseidon(name's number, value's number, salt). Refuses a fact in any other shape. */
function leafOf(fact: unknown): bigint {
  if (!isObject(fact) || Object.keys(fact).sort().join() !== 'name,salt,value') throw new Error('a fact is { name, value, salt }')
  return poseidon3([textNumber(fact.name, "a fact's name"), textNumber(fact.value, "a fact's value"), decimal(fact.salt, "a fact's salt")])
}

/** The tree over a list, level by level from its leaves to its root. */
export function levelsOf(list: unknown): bigint[][] {
  if (!Array.isArray(list)) throw new Error('a facts list is an array')
  if (list.length > FACTS_LISTED) throw new RangeError(`a facts list holds up to ${FACTS_LISTED} facts`)
  const levels = [[...list.map(leafOf), ...Array<bigint>(FACTS_LISTED - list.length).fill(0n)]]
  for (let d = 0; d < DEPTH; d++) {
    const below = levels[d]!
    levels.push(Array.from({ length: below.length / 2 }, (_, i) => poseidon2([below[2 * i]!, below[2 * i + 1]!])))
  }
  return levels
}

/** For a verifier: a fact with its own salt, 31 random bytes read big-endian, so always below BN254's order. */
export function newFact(name: string, value: string): Fact {
  const salt = crypto.getRandomValues(new Uint8Array(31)).reduce((v, b) => (v << 8n) | BigInt(b), 0n)
  const fact = { name, value, salt: salt.toString() }
  leafOf(fact) // refuses a name or a value that is not text
  return fact
}

/**
 * The facts number of a list: the root of the tree over its leaves, in order, then 0s. A verifier
 * that wants its people to show facts signs this as their facts. Refuses more than FACTS_LISTED
 * facts, and a fact in any other shape.
 */
export function factsNumber(list: Fact[]): bigint {
  return levelsOf(list)[DEPTH]![0]!
}
