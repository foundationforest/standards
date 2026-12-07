// The example in README.md, Use it, runs as written, against a host on loopback in place of
// https://host.example.

import assert from 'node:assert/strict'
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { test } from 'node:test'
import { startHost } from './helpers.ts'

test('the example in the README runs', async () => {
  const readme = readFileSync(new URL('../README.md', import.meta.url), 'utf8')
  const example = readme.slice(readme.indexOf('## Use it')).match(/```ts\n([\s\S]*?)```/)?.[1]
  assert.ok(example, 'README.md has a ts example under Use it')
  const host = await startHost()
  const printed: unknown[][] = []
  const log = console.log
  try {
    mkdirSync(new URL('../build/', import.meta.url), { recursive: true })
    writeFileSync(new URL('../build/readme-example.ts', import.meta.url), example.replace("'@foundationforest/hosts'", "'../src/index.ts'").replace("'https://host.example'", JSON.stringify(host.url)))
    console.log = (...args: unknown[]) => void printed.push(args)
    await import(new URL('../build/readme-example.ts', import.meta.url).href)
  } finally {
    console.log = log
    await host.close()
  }
  assert.deepEqual(printed, [
    [{ about: 'calculus, 30 an hour' }, { text: 'chapter 4' }],
    [['the start', { text: 'Thursday at 5?' }]],
  ])
})
