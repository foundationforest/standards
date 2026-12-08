// What it costs: the numbers in README.md, What it costs.
//
//   npm run measure
//
// Each step runs six times, on the seed 00 01 … 1f: the first run is dropped, since it loads and
// warms the code, and the median of the other five is printed.

import { cpus } from 'node:os'
import { accessKey, accessKeyFrom, check, checkMain, folderKey, knockKey, lock, lockWith, mainKey, newKey, open, openWith, profileId, sign, signMain } from '../src/index.ts'

const seed = Uint8Array.from({ length: 32 }, (_, i) => i)
const label = 'tutoring/tutor'
const bytes = new TextEncoder().encode('hello')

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
const signature = await median('a signature, signing', () => sign(key, bytes))
await median('a signature, checking', () => check(key.signing, bytes, signature))
const locked = await median('locking to one access key', () => lock([key.encryption], bytes))
await median('opening it', () => open(key, locked))
const shared = newKey()
const megabyte = new Uint8Array(1 << 20)
const lockedWith = await median('locking 1 MB with a key', () => lockWith(shared, megabyte))
await median('opening it', () => openWith(shared, lockedWith))
console.log(`\nsizes: main public key ${main.publicKey.length}, main signature ${mainSignature.length}, signing key ${key.signing.length}, signature ${signature.length}, encryption key ${key.encryption.length}, locked to one key ${locked.length - bytes.length} more than the content`)
