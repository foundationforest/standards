// What it costs: the numbers in README.md, What one proof costs.
//
//   npm run measure
//
// Each step runs six times, for keys/'s test person (seed 00 01 … 1f): the first run is dropped,
// since it loads and warms the code, and the median of the other five is printed; the slower steps
// run three times, and print the median of the last two. Each proof is made on all cores, as snarkjs
// does by default, and on one, as on a phone that runs it in one thread; its memory at its most is
// the peak resident memory of a separate Node process that proves once. Then the same steps again in
// a process with Node's Buffer taken away, as a browser runs them.

import { execFileSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { cpus } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const noBuffer = process.argv.includes('--no-buffer')
if (noBuffer) {
  const buffer = globalThis.Buffer
  Object.defineProperty(globalThis, 'Buffer', { configurable: true, get: () => (/\(node:|at node:|\/node_modules\//.test(new Error().stack?.split('\n')[2] ?? '') ? buffer : undefined) })
}
const { mainKey, profileId, profileIdNumber } = await import('@foundationforest/keys')
const { madeForOf } = await import('@foundationforest/verifiers')
const { base58 } = await import('@scure/base')
const { groth16 } = await import('snarkjs')
const { checkReportsProof, checkTrustProof, indexKey, listBytes, readList, reportsProof, trustProof } = await import('../src/index.ts')
const { reportsInput } = await import('../src/reports.ts')
const { trustInput } = await import('../src/trust.ts')
const { secretNumber } = await import('../src/secret.ts')

const here = dirname(fileURLToPath(import.meta.url))
const setup = (name: string) => ({ wasm: join(here, `../proof/${name}/setup/${name}.wasm`), zkey: join(here, `../proof/${name}/setup/${name}.zkey`) })
const seed = Uint8Array.from({ length: 32 }, (_, i) => i)
const label = 'tutoring/tutor'
const index = indexKey(new Uint8Array(32).fill(7))
const time = Date.now()
/** 24 labels, six slices of four. */
const labels = ['people', label, ...Array.from({ length: 22 }, (_, i) => `market-${i}/role`)]
/** Lines for profile ids that stand for strangers: random 31 bytes, so each is below BN254_R. */
const strangers = (count: number, width: number) =>
  Array.from({ length: count }, () => ({ profileId: base58.encode(Uint8Array.of(0, ...crypto.getRandomValues(new Uint8Array(31)))), numbers: Array<number>(width).fill(1) }))
const mine = await Promise.all(labels.slice(0, 3).map(async (l, i) => ({ profileId: await profileId(seed, l), numbers: [i + 1] })))
const reports = (count: number, named = labels) => listBytes(index, { kind: 'reports', lines: [...mine, ...strangers(count, 1)], time, days: 30, labels: named })
const people = { profileId: await profileId(seed, 'people'), numbers: [80, 3, 12] }
const trust = (count: number) => listBytes(index, { kind: 'trust', lines: [people, ...strangers(count, 3)], time, days: 30 })
const shown = { folder: base58.encode((await mainKey(seed, label)).publicKey), label, profileId: await profileId(seed, label) }

// One proof, for the peak memory of a process that makes it and nothing else: one slice of four,
// a first slice, taking in 0 and passing on a hidden sum.
const once = process.argv.indexOf('--prove-once')
if (once >= 0) {
  const [what, threads] = [process.argv[once + 1], process.argv[once + 2]]
  const options = threads === 'one' ? { singleThread: true } : undefined
  // snarkjs's sixth argument, its prover's options: `singleThread` proves in this thread alone.
  const fullProve = groth16.fullProve as (input: unknown, wasm: string, zkey: string, logger: undefined, witness: undefined, options?: { singleThread: boolean }) => Promise<unknown>
  const secret = await secretNumber(seed)
  const id = profileIdNumber(await profileId(seed, label))
  const madeFor = madeForOf(shown.folder)
  if (what === 'reports') {
    const list = readList(reports(1000, labels.slice(0, 4)), index.key)
    await fullProve(reportsInput(secret, list, { slice: labels.slice(0, 4), label, profileId: id, madeFor, sumIn: 0n, blindIn: 0n, blindOut: 1n }).input, setup('reports').wasm, setup('reports').zkey, undefined, undefined, options)
  } else {
    const list = readList(trust(1000), index.key)
    await fullProve(trustInput(secret, list, { from: 'people', label, profileId: id, madeFor }).input, setup('trust').wasm, setup('trust').zkey, undefined, undefined, options)
  }
  console.log(Math.round(process.resourceUsage().maxRSS / 1024))
  process.exit(0)
}

async function median<T>(what: string, run: () => T | Promise<T>, times = 6): Promise<T> {
  const took: number[] = []
  let last!: T
  for (let i = 0; i < times; i++) {
    const start = performance.now()
    last = await run()
    took.push(performance.now() - start)
  }
  const rest = took.slice(1).sort((a, b) => a - b)
  const mid = rest.length % 2 ? rest[(rest.length - 1) / 2]! : (rest[rest.length / 2 - 1]! + rest[rest.length / 2]!) / 2
  console.log(`${what.padEnd(56)} ${mid.toFixed(mid < 10 ? 2 : 0).padStart(8)} ms   (first run ${took[0]!.toFixed(0)} ms)`)
  return last
}

console.log(`Node ${process.version}, ${cpus()[0]?.model}, ${cpus().length} cores${noBuffer ? ', Buffer taken away' : ''}\n`)

// The lists, on the index's side and on the app's.
for (const count of [10_000, 100_000]) {
  const bytes = await median(`an index writes a reports list of ${count} lines`, () => reports(count), 3)
  await median(`an app takes it in: checks it and builds its tree`, () => readList(bytes, index.key), 3)
  if (!noBuffer) console.log(`  it is ${(bytes.length / 1e6).toFixed(2)} MB`)
}
const trustBytes = trust(100_000)
await median('an app takes in a trust list of 100000 lines', () => readList(trustBytes, index.key), 3)
if (!noBuffer) console.log(`  it is ${(trustBytes.length / 1e6).toFixed(2)} MB\n`)

// The proofs, on lists of 10000 lines.
const four = readList(reports(10_000, labels.slice(0, 4)), index.key)
const all = readList(reports(10_000), index.key)
const trustList = readList(trust(10_000), index.key)
const one = await median('a reports proof for 4 labels, one slice, making it', () => reportsProof({ seed, list: four, label, artifacts: setup('reports') }))
await median('checking it', () => checkReportsProof({ ...one, ...shown }))
const six = await median('a reports proof for 24 labels, six slices, making it', () => reportsProof({ seed, list: all, label, artifacts: setup('reports') }), 3)
await median('checking it', () => checkReportsProof({ ...six, ...shown }), 3)
const t = await median('a trust proof, making it', () => trustProof({ seed, list: trustList, from: 'people', label, artifacts: setup('trust') }))
await median('checking it', () => checkTrustProof({ ...t, ...shown }))

if (!noBuffer) {
  console.log()
  for (const proof of ['reports', 'trust'] as const) {
    const record = JSON.parse(readFileSync(join(here, `../proof/${proof}/setup/setup.json`), 'utf8'))
    const mb = (file: string) => (record.files[file].bytes / 1e6).toFixed(1)
    console.log(`${proof}: ${record.circuit.constraints} constraints, proving key ${mb(`${proof}.zkey`)} MB, witness generator ${mb(`${proof}.wasm`)} MB`)
    for (const threads of ['all', 'one']) {
      const start = performance.now()
      const peak = execFileSync(process.execPath, [fileURLToPath(import.meta.url), '--prove-once', proof, threads], { encoding: 'utf8' }).trim()
      console.log(`  proving once in a new process on ${threads === 'all' ? 'all cores' : 'one thread'}: ${((performance.now() - start) / 1000).toFixed(1)} s with the process's start, peak memory ${peak} MB`)
    }
  }
  console.log(`a reports proof's entry body is ${JSON.stringify(one.body).length} bytes of text for one slice, ${JSON.stringify(six.body).length} for six; a trust proof's ${JSON.stringify(t.body).length}`)
  console.log(`a line is 36 bytes in a reports list, 44 in a trust list\n`)
  execFileSync(process.execPath, [fileURLToPath(import.meta.url), '--no-buffer'], { stdio: 'inherit' })
}
await (globalThis as { curve_bn128?: { terminate(): Promise<void> } }).curve_bn128?.terminate()
process.exit(0)
