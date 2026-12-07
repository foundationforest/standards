// The verifier's signature (../README.md, The verifier's signature). A verifier signs for a person's
// number at it, which the person's device sends it once: Poseidon(name hash, number, facts), the
// name hash being keys/'s textHash of `forest/verifier/<name>` read as a number. It hashes what it
// signs itself, name hash first, and never signs a raw number it is handed, so nothing it signs for
// another purpose can pass as this.
//
// Its JSON is the one form it travels and is kept in, and is a canonical entry body as it is:
//   { key, name, number, facts, signature, factList? }
// number and facts in decimal text, signature the 64 bytes as zk-kit packs them in base64url. Any
// other field is the verifier's, and passes through as it came.

import { TEXT, textHash } from '@foundationforest/keys'
import { base64urlnopad, hex } from '@scure/base'
import { poseidon3 } from 'poseidon-lite/poseidon3'
import { type EdDSASignature, type Point, type VerifierKey, checkNumber, packSignature, pointOf, signNumber, unpackSignature } from './key.ts'
import { DEPTH, type Fact, decimal, isObject, isText, levelsOf } from './list.ts'

/**
 * A verifier's signature, as JSON. The person keeps it; the main way is a locked entry in their
 * Profiles folder (`signaturePath`).
 */
export type VerifierSignature = {
  /** The verifier key: its 32 packed bytes in lowercase hex. */
  key: string
  /** The name the verifier publishes as its own, used exactly as given. */
  name: string
  /** The person's number at this verifier, in decimal text. */
  number: string
  /** The number signed as the person's facts, in decimal text: the root of `factList`, when there is one. */
  facts: string
  /** The signature's 64 bytes, R8 packed then S, in base64url without padding. */
  signature: string
  /** The facts list the facts number was made from. Beside the signature, not signed: its root is. */
  factList?: Fact[]
  [field: string]: unknown
}

/** A signature read: its JSON, and the numbers in it. */
export type Read = {
  json: VerifierSignature
  point: Point
  nameHash: bigint
  number: bigint
  facts: bigint
  signed: EdDSASignature
  /** The tree over the facts list, when there is one. */
  levels?: bigint[][]
}

/** A text's hash, read big-endian as a number. */
export const hashNumber = (text: string): bigint => textHash(text).reduce((v, b) => (v << 8n) | BigInt(b), 0n)

/** What a verifier signs: Poseidon(name hash, number, facts). */
export function signedNumber(nameHash: bigint, number: bigint, facts: bigint): bigint {
  return poseidon3([nameHash, number, facts])
}

/**
 * For a verifier: sign for a person's number, under its name. `facts` is the number it signs as the
 * person's facts: `factsNumber(factList)` when it wants them to show facts, any number below BN254's
 * order otherwise. Fields it adds beside these pass through.
 */
export function signPerson(
  verifier: Pick<VerifierKey, 'scalar' | 'key'>,
  statement: { name: string; number: bigint; facts: bigint; factList?: Fact[]; [field: string]: unknown },
): VerifierSignature {
  const { name, number, facts, factList, ...added } = statement
  if (!isText(name)) throw new Error("a verifier's name is text")
  const json: VerifierSignature = { ...added, key: verifier.key, name, number: String(number), facts: String(facts), signature: '' }
  if (factList !== undefined) json.factList = factList
  const read = readFields(json, false)
  json.signature = base64urlnopad.encode(packSignature(signNumber(verifier, signedNumber(read.nameHash, read.number, read.facts))))
  return readFields(json, true).json
}

/**
 * Read a signature's JSON. Refuses any field of the standard's in any other spelling, and a facts
 * list that does not make its facts number; passes every other field through. Whether its key
 * signed it is `checkSignature`'s to say.
 */
export function readSignature(value: unknown): VerifierSignature {
  return readFields(value, true).json
}

/** Is this a signature's JSON in its one spelling, and did its key sign it, under its name? */
export function checkSignature(value: unknown): boolean {
  try {
    const read = readFields(value, true)
    return checkNumber(read.point, signedNumber(read.nameHash, read.number, read.facts), read.signed)
  } catch {
    return false
  }
}

/** A signature's JSON, read and checked for spelling. */
export function readFields(value: unknown, signed: true): Read
export function readFields(value: unknown, signed: false): Omit<Read, 'signed'>
export function readFields(value: unknown, signed: boolean): Read | Omit<Read, 'signed'> {
  if (!isObject(value)) throw new Error("a verifier's signature is an object")
  const { key, name, number, facts, signature, factList } = value
  const point = pointOf(key)
  if (!isText(name)) throw new Error("a verifier's name is text")
  const read = { json: value as VerifierSignature, point, nameHash: hashNumber(TEXT.verifier(name)), number: decimal(number, 'number'), facts: decimal(facts, 'facts') }
  let levels: bigint[][] | undefined
  if ('factList' in value) {
    levels = levelsOf(factList)
    if (levels[DEPTH]![0] !== read.facts) throw new Error('this facts list does not make the facts number')
  }
  if (!signed) return { ...read, levels }
  const bytes = typeof signature === 'string' && /^[A-Za-z0-9_-]{86}$/.test(signature) ? decode(signature) : null
  const unpacked = bytes ? unpackSignature(bytes) : null
  if (!unpacked) throw new Error("a signature is its 64 bytes in base64url, R8 on the curve and S below Baby Jubjub's order, in their one spelling")
  return { ...read, levels, signed: unpacked }
}

/** Bytes from base64url without padding, or null unless encoding them again gives the same text. */
export function decode(text: string): Uint8Array | null {
  try {
    const bytes = base64urlnopad.decode(text)
    return base64urlnopad.encode(bytes) === text ? bytes : null
  } catch {
    return null
  }
}

/**
 * Where the main way keeps a signature: a locked entry in the person's Profiles folder, the folder of
 * the empty label, at `signature/<id>`, the id 16 random bytes in lowercase hex. Paths of locked
 * entries are public, so the path says nothing of which verifier or key; and a key can sign one
 * person more than once, so two devices never write to the same path.
 */
export function signaturePath(): string {
  return `signature/${hex.encode(crypto.getRandomValues(new Uint8Array(16)))}`
}
