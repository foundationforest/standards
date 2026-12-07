// Test helpers: real HTTP hosts on loopback ports, a clock tests can move, and a host's answers in short.

import assert from 'node:assert/strict'
import { concat } from '../src/bytes.ts'
import type { Entry } from '../src/entry.ts'
import { TestHost } from '../src/test-host.ts'

export async function startHost(options: { now?: () => number; origin?: string } = {}): Promise<TestHost> {
  const host = new TestHost(options)
  await host.listen()
  return host
}

export class Clock {
  t: number
  constructor(t: number) {
    this.t = t
  }
  now = () => this.t
  advance(ms: number) {
    this.t += ms
    return this.t
  }
}

/** Give a host entries, as one request; each answer's error code, or 'ok'. */
export async function give(host: TestHost, ...entries: Entry[]): Promise<string[]> {
  return (await host.accept(concat(...entries.map((e) => e.bytes)))).map((r) => (r.ok ? 'ok' : r.error!))
}

/** Give a host entries, and require it takes each. */
export async function taken(host: TestHost, ...entries: Entry[]): Promise<void> {
  assert.deepEqual(await give(host, ...entries), entries.map(() => 'ok'))
}
