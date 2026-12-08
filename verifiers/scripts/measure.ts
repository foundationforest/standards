// What it costs: the numbers in README.md, What it costs.
//
//   npm run measure
//
// Each step runs six times, for keys/'s test person (seed 00 01 … 1f): the first run is dropped,
// since it loads and warms the code, and the median of the other five is printed. Proving memory is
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
const { mainKey, verifierNumber } = await import('@foundationforest/keys')
const { base58 } = await import('@scure/base')
const { checkFactsProof, checkSignature, checkVerificationProof, checkVerificationProofFor, factsNumber, factsProof, newFact, signPerson, verificationProof, verificationProofFor, verifierKey } = await import('../src/index.ts')

const here = dirname(fileURLToPath(import.meta.url))
const setup = (name: string) => ({ wasm: join(here, `../proof/${name}/setup/${name}.wasm`), zkey: join(here, `../proof/${name}/setup/${name}.zkey`) })
const seed = Uint8Array.from({ length: 32 }, (_, i) => i)
const label = 'tutoring/tutor'
const name = 'verifier-a.example'
const verifier = verifierKey(new Uint8Array(32).fill(1))
const factList = Array.from({ length: 256 }, (_, i) => newFact(`fact ${i}`, `value ${i}`))
const show = factList.slice(0, 8).map(({ name, value }) => ({ name, value }))
const number = await verifierNumber(seed, name)
const shown = { folder: base58.encode((await mainKey(seed, label)).publicKey), label }
const time = Date.now()

const prove = {
  verification: () => verificationProof({ seed, signature, label, artifacts: setup('verification') }),
  verificationFor: () => verificationProofFor({ seed, signature, label, time, to: 'reader', artifacts: setup('verification') }),
  facts: () => factsProof({ seed, signature, label, show, time, to: 'reader', artifacts: setup('facts') }),
}

const once = process.argv[process.argv.indexOf('--prove-once') + 1] as keyof typeof prove | undefined
const signature = signPerson(verifier, { name, number, facts: factsNumber(factList), factList })
if (process.argv.includes('--prove-once')) {
  await prove[once!]()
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

console.log(`Node ${process.version}, ${cpus()[0]?.model}, ${cpus().length} cores${noBuffer ? ', Buffer taken away' : ''}\n`)
await median('a facts number, 256 facts', () => factsNumber(factList))
await median('signing for a person, 256 facts beside it', () => signPerson(verifier, { name, number, facts: factsNumber(factList), factList }))
await median('checking that signature', () => checkSignature(signature))
const v = await median('the verification proof, making it', prove.verification)
await median('the verification proof, checking it', () => checkVerificationProof({ ...v, ...shown }))
const r = await median('one made for a reader, making it', prove.verificationFor)
await median('one made for a reader, checking it', () => checkVerificationProofFor({ body: r, ...shown, to: 'reader', oldest: time }))
const f = await median('the facts proof, 8 facts shown, making it', prove.facts)
await median('the facts proof, checking it', () => checkFactsProof({ body: f, ...shown, to: 'reader', oldest: time }))

if (!noBuffer) {
  console.log()
  for (const proof of ['verification', 'facts'] as const) {
    const record = JSON.parse(readFileSync(join(here, `../proof/${proof}/setup/setup.json`), 'utf8'))
    const peak = execFileSync(process.execPath, [fileURLToPath(import.meta.url), '--prove-once', proof], { encoding: 'utf8' }).trim()
    const mb = (file: string) => (record.files[file].bytes / 1e6).toFixed(1)
    console.log(`${proof}: ${record.circuit.constraints} constraints, proving key ${mb(`${proof}.zkey`)} MB, witness generator ${mb(`${proof}.wasm`)} MB, proving once in a new process: peak memory ${peak} MB`)
  }
  console.log(`a verification proof's entry body is ${JSON.stringify(v.body).length} bytes of text, one made for a reader ${JSON.stringify(r).length} as a message body, a facts proof's message body ${JSON.stringify(f).length}\n`)
  execFileSync(process.execPath, [fileURLToPath(import.meta.url), '--no-buffer'], { stdio: 'inherit' })
}
await (globalThis as { curve_bn128?: { terminate(): Promise<void> } }).curve_bn128?.terminate()
process.exit(0)
