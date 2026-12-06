// What it costs: the numbers in README.md, What it costs.
//
//   npm run measure
//
// Each step runs six times, on the seed 00 01 … 1f: the first run is dropped, since it loads and
// warms the code, and the median of the other five is printed. Proving memory is the peak resident
// memory of a separate Node process that proves once.

import { execFileSync } from 'node:child_process'
import { cpus } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { accessKey, accessKeyFrom, check, checkMain, checkMainKeyProof, checkSmall, folderKey, knockKey, lock, lockWith, mainKey, mainKeyProof, newKey, open, openWith, profileId, sign, signMain, signSmall } from '../src/index.ts'

const here = dirname(fileURLToPath(import.meta.url))
const artifacts = { wasm: join(here, '../proof/setup/main-key.wasm'), zkey: join(here, '../proof/setup/main-key.zkey') }
const seed = Uint8Array.from({ length: 32 }, (_, i) => i)
const label = 'tutoring/tutor'
const bytes = new TextEncoder().encode('hello')

if (process.argv.includes('--prove-once')) {
  const main = await mainKey(seed, label)
  await mainKeyProof(seed, label, main.publicKey, artifacts)
  console.log(Math.round(process.resourceUsage().maxRSS / 1024))
  process.exit(0)
}

async function median<T>(what: string, run: () => T | Promise<T>): Promise<T> {
  const times: number[] = []
  let last!: T
  for (let i = 0; i < 6; i++) {
    const start = performance.now()
    last = await run()
    times.push(performance.now() - start)
  }
  const five = times.slice(1).sort((a, b) => a - b)
  console.log(`${what.padEnd(46)} ${five[2]!.toFixed(five[2]! < 10 ? 2 : 0).padStart(8)} ms   (first run ${times[0]!.toFixed(0)} ms)`)
  return last
}

console.log(`Node ${process.version}, ${cpus()[0]?.model}, ${cpus().length} cores\n`)
await median('a profile id, from the seed', () => profileId(seed, label))
const main = await median('the main key, made', () => mainKey(seed, label))
const mainSignature = await median('the main key, signing', () => signMain(main, bytes))
await median('the main key, checking', () => checkMain(main.publicKey, bytes, mainSignature))
const key = await median('an access key, made from the main key', () => accessKey(main.secret, '000102030405060708090a0b0c0d0e0f'))
await median('an access key, made from its secret', () => accessKeyFrom(key.secret))
await median('a knock key, made from the main key', () => knockKey(main.secret, 1))
await median('a folder key, made from the main key', () => folderKey(main.secret, 1))
const full = await median('a full signature, signing', () => sign(key, bytes))
await median('a full signature, checking', () => check(key.signing, bytes, full))
const small = await median('a small signature, signing', () => signSmall(key, bytes))
await median('a small signature, checking', () => checkSmall(key.small, bytes, small))
const locked = await median('locking to one access key', () => lock([key.encryption], bytes))
await median('opening it', () => open(key, locked))
const shared = newKey()
const megabyte = new Uint8Array(1 << 20)
const lockedWith = await median('locking 1 MB with a key', () => lockWith(shared, megabyte))
await median('opening it', () => openWith(shared, lockedWith))
const proof = await median('the main key proof, proving', () => mainKeyProof(seed, label, main.publicKey, artifacts))
await median('the main key proof, checking', () => checkMainKeyProof(proof))
const peak = execFileSync(process.execPath, [fileURLToPath(import.meta.url), '--prove-once'], { encoding: 'utf8' }).trim()
console.log(`\nproving once in a new process: peak memory ${peak} MB`)
console.log(`sizes: main signature ${mainSignature.length}, full signature ${full.length}, small signature ${small.length}, locked to one key ${locked.length - bytes.length} more than the content`)
process.exit(0)
