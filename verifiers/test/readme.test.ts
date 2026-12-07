// The example in README.md, Use it, runs as written.

import assert from 'node:assert/strict'
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { after, test } from 'node:test'
import { stopCurve } from './fixtures.ts'

after(stopCurve)

test('the example in the README runs', async () => {
  const readme = readFileSync(new URL('../README.md', import.meta.url), 'utf8')
  const example = readme.slice(readme.indexOf('## Use it')).match(/```ts\n([\s\S]*?)```/)?.[1]
  assert.ok(example, 'README.md has a ts example under Use it')
  assert.ok(example.includes("from '@foundationforest/verifiers'"))
  const printed: unknown[][] = []
  const log = console.log
  try {
    mkdirSync(new URL('../build/', import.meta.url), { recursive: true })
    writeFileSync(new URL('../build/readme-example.ts', import.meta.url), example.replace("'@foundationforest/verifiers'", "'../src/index.ts'"))
    console.log = (...args: unknown[]) => void printed.push(args)
    await import(new URL('../build/readme-example.ts', import.meta.url).href)
  } finally {
    console.log = log
  }
  assert.equal(printed.length, 3)
  assert.deepEqual(printed[0], [true])
  const verified = printed[1]![0] as { key: string; name: string }
  assert.match(verified.key, /^[0-9a-f]{64}$/)
  assert.equal(verified.name, 'verifier.example')
  const facts = printed[2]![0] as { key: string; shown: unknown }
  assert.equal(facts.key, verified.key)
  assert.deepEqual(facts.shown, [{ name: 'city', value: 'Lima' }])
})
