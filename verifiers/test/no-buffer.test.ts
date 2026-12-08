// The library as a browser runs it: with no Buffer. Node's global is taken away before the library
// and keys/ load; then a verifier signs, the device makes each proof, and a reader checks each.

import assert from 'node:assert/strict'
import { dirname, join } from 'node:path'
import { after, test } from 'node:test'
import { fileURLToPath } from 'node:url'

// To the library and keys/, Buffer is undefined. Node's internals and the dependencies still see it:
// Node loads the dependencies' Node builds, where a browser's bundler takes their browser builds.
const buffer = globalThis.Buffer
Object.defineProperty(globalThis, 'Buffer', { configurable: true, get: () => (/\(node:|at node:|\/node_modules\//.test(new Error().stack?.split('\n')[2] ?? '') ? buffer : undefined) })
const { mainKey, verifierNumber } = await import('@foundationforest/keys')
const { base58 } = await import('@scure/base')
const { checkFactsProof, checkSignature, checkVerificationProof, checkVerificationProofFor, factsNumber, factsProof, newFact, signPerson, verificationProof, verificationProofFor, verifierKey } = await import('../src/index.ts')

const here = dirname(fileURLToPath(import.meta.url))
const setup = (name: string) => ({ wasm: join(here, `../proof/${name}/setup/${name}.wasm`), zkey: join(here, `../proof/${name}/setup/${name}.zkey`) })
const seed = Uint8Array.from({ length: 32 }, (_, i) => i)
const label = 'tutoring/tutor'
const name = 'verifier-a.example'

after(() => (globalThis as { curve_bn128?: { terminate(): Promise<void> } }).curve_bn128?.terminate())

test('with no Buffer: a verifier signs, the device makes every proof, and a reader checks each', async () => {
  assert.equal(typeof Buffer, 'undefined')
  const verifier = verifierKey(crypto.getRandomValues(new Uint8Array(32)))
  const factList = [newFact('given name', 'Ana'), newFact('nationality', 'ES')]
  const signature = signPerson(verifier, { name, number: await verifierNumber(seed, name), facts: factsNumber(factList), factList })
  assert.equal(checkSignature(JSON.parse(JSON.stringify(signature))), true)
  const shown = { folder: base58.encode((await mainKey(seed, label)).publicKey), label }
  const { path, body } = await verificationProof({ seed, signature, label, artifacts: setup('verification') })
  assert.deepEqual(await checkVerificationProof({ path, body: JSON.parse(JSON.stringify(body)), ...shown }), { key: verifier.key, name, profileId: body.profileId })
  const time = Date.now()
  const forReader = await verificationProofFor({ seed, signature, label, time, to: 'reader', artifacts: setup('verification') })
  assert.deepEqual(await checkVerificationProofFor({ body: JSON.parse(JSON.stringify(forReader)), ...shown, to: 'reader', oldest: time }), forReader.verificationProof)
  const message = await factsProof({ seed, signature, label, show: [{ name: 'nationality', value: 'ES' }], time, to: 'reader', artifacts: setup('facts') })
  const checked = await checkFactsProof({ body: JSON.parse(JSON.stringify(message)), ...shown, to: 'reader', oldest: time })
  assert.deepEqual(checked, message.factsProof)
})
