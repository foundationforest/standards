// The library as a browser runs it: with no Buffer. Node's global is taken away before the library
// and keys/ load; then an index serves both lists, the device takes each in and makes each proof,
// and a reader checks each.

import assert from 'node:assert/strict'
import { dirname, join } from 'node:path'
import { after, test } from 'node:test'
import { fileURLToPath } from 'node:url'

// To the library and keys/, Buffer is undefined. Node's internals and the dependencies still see it:
// Node loads the dependencies' Node builds, where a browser's bundler takes their browser builds.
const buffer = globalThis.Buffer
Object.defineProperty(globalThis, 'Buffer', { configurable: true, get: () => (/\(node:|at node:|\/node_modules\//.test(new Error().stack?.split('\n')[2] ?? '') ? buffer : undefined) })
const { mainKey, profileId } = await import('@foundationforest/keys')
const { base58 } = await import('@scure/base')
const { checkReportsProof, checkTrustProof, indexKey, listBytes, readList, reportsProof, trustProof } = await import('../src/index.ts')

const here = dirname(fileURLToPath(import.meta.url))
const setup = (name: string) => ({ wasm: join(here, `../proof/${name}/setup/${name}.wasm`), zkey: join(here, `../proof/${name}/setup/${name}.zkey`) })
const seed = Uint8Array.from({ length: 32 }, (_, i) => i)
const label = 'tutoring/tutor'

after(() => (globalThis as { curve_bn128?: { terminate(): Promise<void> } }).curve_bn128?.terminate())

test('with no Buffer: an index serves both lists, the device makes both proofs, and a reader checks each', async () => {
  assert.equal(typeof Buffer, 'undefined')
  const index = indexKey(crypto.getRandomValues(new Uint8Array(32)))
  const time = Date.now()
  const reports = readList(listBytes(index, { kind: 'reports', lines: [{ profileId: await profileId(seed, label), numbers: [2] }], time, days: 30, labels: ['people', label, 'rooms/host', 'rooms/guest', 'jobs/worker'] }), index.key)
  const trust = readList(listBytes(index, { kind: 'trust', lines: [{ profileId: await profileId(seed, 'people'), numbers: [80, 3, 12] }], time, days: 30 }), index.key)
  const shown = { folder: base58.encode((await mainKey(seed, label)).publicKey), label, profileId: await profileId(seed, label) }
  // Five labels, two slices: the first passes on a hidden sum behind a random blind.
  const r = await reportsProof({ seed, list: reports, label, artifacts: setup('reports') })
  assert.equal(r.body.slices.length, 2)
  assert.equal(((await checkReportsProof({ ...r, body: JSON.parse(JSON.stringify(r.body)), ...shown })) as { total: number } | null)?.total, 2)
  const t = await trustProof({ seed, list: trust, from: 'people', label, artifacts: setup('trust') })
  assert.deepEqual(((await checkTrustProof({ ...t, body: JSON.parse(JSON.stringify(t.body)), ...shown })) as { numbers: number[] } | null)?.numbers, [80, 3, 12])
})
