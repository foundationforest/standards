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
  assert.ok(example.includes("from '@foundationforest/indexes'"))
  const printed: unknown[][] = []
  const log = console.log
  try {
    mkdirSync(new URL('../build/', import.meta.url), { recursive: true })
    writeFileSync(new URL('../build/readme-example.ts', import.meta.url), example.replace("'@foundationforest/indexes'", "'../src/index.ts'"))
    console.log = (...args: unknown[]) => void printed.push(args)
    await import(new URL('../build/readme-example.ts', import.meta.url).href)
  } finally {
    console.log = log
  }
  assert.equal(printed.length, 2)
  const reports = printed[0]![0] as { key: string; profileId: string; total: number; labels: string[]; days: number }
  assert.match(reports.key, /^[0-9a-f]{64}$/)
  assert.equal(reports.total, 3)
  assert.deepEqual(reports.labels, ['people', 'tutoring/tutor', 'rooms/host'])
  assert.equal(reports.days, 30)
  const trust = printed[1]![0] as { key: string; profileId: string; from: string; numbers: number[] }
  assert.equal(trust.key, reports.key)
  assert.equal(trust.profileId, reports.profileId)
  assert.equal(trust.from, 'people')
  assert.deepEqual(trust.numbers, [80, 3, 12])
})
