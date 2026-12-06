// The library as a browser runs it: with no Buffer. Node's global is taken away before the library
// loads; then a device derives a profile, proves its main key, signs with an access key and locks to
// it, to a knock key and with a folder key, and a reader checks each.

import assert from 'node:assert/strict'
import { dirname, join } from 'node:path'
import { after, test } from 'node:test'
import { fileURLToPath } from 'node:url'

// To the library, Buffer is undefined. Node's internals and the dependencies still see it: Node
// loads the dependencies' Node builds, where a browser's bundler takes their browser builds.
const buffer = globalThis.Buffer
Object.defineProperty(globalThis, 'Buffer', { configurable: true, get: () => (/\(node:|at node:|\/node_modules\//.test(new Error().stack?.split('\n')[2] ?? '') ? buffer : undefined) })
const { accessKey, check, checkMain, checkMainKeyProof, checkSmall, exportWords, folderKey, importWords, knockKey, lock, lockWith, mainKey, mainKeyProof, newAccessKeyId, newKey, open, openWith, profileId, sign, signMain, signSmall, verifierNumber } = await import('../src/index.ts')

const here = dirname(fileURLToPath(import.meta.url))
const artifacts = { wasm: join(here, '../proof/setup/main-key.wasm'), zkey: join(here, '../proof/setup/main-key.zkey') }
const seed = Uint8Array.from({ length: 32 }, (_, i) => i)
const LABEL = 'tutoring/tutor'
const bytes = new TextEncoder().encode('hello')

// snarkjs keeps its BN254 curve, and the curve's worker threads, alive in a global of
// ffjavascript's: stopping them lets this file's process end, so every result is reported.
after(() => (globalThis as { curve_bn128?: { terminate(): Promise<void> } }).curve_bn128?.terminate())

test('with no Buffer: a device derives a profile, proves its main key, signs and locks; a reader checks', async () => {
  assert.equal(typeof Buffer, 'undefined')
  assert.deepEqual(importWords(exportWords(seed)), seed)
  const main = await mainKey(seed, LABEL)
  const proof = await mainKeyProof(seed, LABEL, main.publicKey, artifacts)
  assert.equal(proof.id, await profileId(seed, LABEL))
  assert.equal(await checkMainKeyProof(proof), true)
  assert.equal(typeof (await verifierNumber(seed, 'verifier-a.example')), 'bigint')
  assert.equal(checkMain(main.publicKey, bytes, signMain(main, bytes)), true)
  const key = await accessKey(main.secret, newAccessKeyId())
  assert.equal(check(key.signing, bytes, sign(key, bytes)), true)
  assert.equal(checkSmall(key.small, bytes, signSmall(key, bytes)), true)
  assert.deepEqual(await open(key, await lock([key.encryption], bytes)), bytes)
  const shared = newKey()
  assert.deepEqual(await openWith(shared, await lockWith(shared, bytes)), bytes)
  const knock = await knockKey(main.secret, 1)
  assert.deepEqual(await open(knock, await lock([knock.encryption], bytes)), bytes)
  const folder = await folderKey(main.secret, 1)
  assert.deepEqual(await openWith(folder, await lockWith(folder, bytes)), bytes)
})
