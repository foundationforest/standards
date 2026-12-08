// The library as a browser runs it: with no Buffer. Node's global is taken away before the library
// loads; then a device derives a profile, signs with its main key and an access key, and locks to
// it, to a knock key and with a folder key, and a reader checks each.

import assert from 'node:assert/strict'
import { test } from 'node:test'

// To the library, Buffer is undefined. Node's internals and the dependencies still see it: Node
// loads the dependencies' Node builds, where a browser's bundler takes their browser builds.
const buffer = globalThis.Buffer
Object.defineProperty(globalThis, 'Buffer', { configurable: true, get: () => (/\(node:|at node:|\/node_modules\//.test(new Error().stack?.split('\n')[2] ?? '') ? buffer : undefined) })
const { accessKey, check, checkMain, exportWords, folderKey, importWords, knockKey, lock, lockWith, mainKey, newAccessKeyId, newKey, open, openWith, profileId, profileIdNumber, sign, signMain, verifierNumber } = await import('../src/index.ts')

const seed = Uint8Array.from({ length: 32 }, (_, i) => i)
const LABEL = 'tutoring/tutor'
const bytes = new TextEncoder().encode('hello')

test('with no Buffer: a device derives a profile, signs and locks; a reader checks', async () => {
  assert.equal(typeof Buffer, 'undefined')
  assert.deepEqual(importWords(exportWords(seed)), seed)
  const id = await profileId(seed, LABEL)
  assert.equal(typeof profileIdNumber(id), 'bigint')
  assert.equal(typeof (await verifierNumber(seed, 'verifier-a.example')), 'bigint')
  const main = await mainKey(seed, LABEL)
  assert.equal(checkMain(main.publicKey, bytes, signMain(main, bytes)), true)
  const key = await accessKey(main.secret, newAccessKeyId())
  assert.equal(check(key.signing, bytes, sign(key, bytes)), true)
  assert.deepEqual(await open(key, await lock([key.encryption], bytes)), bytes)
  const shared = newKey()
  assert.deepEqual(await openWith(shared, await lockWith(shared, bytes)), bytes)
  const knock = await knockKey(main.secret, 1)
  assert.deepEqual(await open(knock, await lock([knock.encryption], bytes)), bytes)
  const folder = await folderKey(main.secret, 1)
  assert.deepEqual(await openWith(folder, await lockWith(folder, bytes)), bytes)
})
