// The codes README.md marks in brackets: hosts' CODES, then CONVERSATION_CODES, this package's own,
// exactly the marks hosts' list lacks, each once, in the order the README first marks them.

import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { ALL_CODES, CODES, CONVERSATION_CODES } from './lib.ts'

test('CONVERSATION_CODES is every code the README marks that hosts does not, in the order it first marks them; ALL_CODES holds every mark', () => {
  const readme = readFileSync(new URL('../README.md', import.meta.url), 'utf8')
  // A mark is one code or a comma list in brackets, across line breaks; a link's text is not one.
  const marks = [...readme.matchAll(/\[(`[a-z_]+`(?:,\s+`[a-z_]+`)*)\](?!\()/g)]
  const marked = new Set(marks.flatMap((m) => [...m[1]!.matchAll(/`([a-z_]+)`/g)].map((c) => c[1]!)))
  const hosts = new Set<string>(CODES)
  assert.deepEqual([...CONVERSATION_CODES], [...marked].filter((c) => !hosts.has(c)))
  assert.equal(new Set(ALL_CODES).size, ALL_CODES.length, 'a code is listed twice')
  for (const code of marked) assert.ok(ALL_CODES.includes(code), `${code} is in no list`)
})
