// Check each setup's files against their hashes.
//
//   npm run fetch
//
// The proving key, the witness generator and the verification key of each circuit are committed in
// proof/<circuit>/setup/, pinned by SHA-256 in its setup.json. Nothing is downloaded: a file that
// does not match its hash fails, and is never used to prove.

import { createHash } from 'node:crypto'
import { existsSync, readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

type Entry = { bytes: number; sha256: string }

const root = join(dirname(fileURLToPath(import.meta.url)), '..')

let failed = false
for (const name of ['verification', 'facts']) {
  const dir = join(root, 'proof', name, 'setup')
  const setup = JSON.parse(readFileSync(join(dir, 'setup.json'), 'utf8')) as { files: Record<string, Entry> }
  for (const [file, entry] of Object.entries(setup.files)) {
    const path = join(dir, file)
    const got = existsSync(path) ? createHash('sha256').update(readFileSync(path)).digest('hex') : 'missing'
    if (got !== entry.sha256) {
      console.log(`proof/${name}/setup/${file}: WRONG, want ${entry.sha256}, got ${got}`)
      failed = true
    } else {
      console.log(`proof/${name}/setup/${file}: committed, hash matches`)
    }
  }
}
if (failed) process.exit(1)
