// The two entries: `@foundationforest/verifiers/signature` gives the signature functions, the same
// ones the main entry gives, and loads no proving library.

import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import * as main from '../src/index.ts'
import * as only from '../src/signature-only.ts'

const here = dirname(fileURLToPath(import.meta.url))

/** Every module a fresh Node loads to import `entry`, by URL. */
function loaded(entry: string): string[] {
  const script = `
    import { registerHooks } from 'node:module'
    const seen = []
    registerHooks({ resolve(specifier, context, next) { const r = next(specifier, context); seen.push(r.url); return r } })
    await import(${JSON.stringify(pathToFileURL(entry).href)})
    console.log(JSON.stringify(seen))`
  return JSON.parse(execFileSync(process.execPath, ['--disable-warning=ExperimentalWarning', '--input-type=module', '-e', script], { encoding: 'utf8' }))
}

test('the signature entry gives the main entry’s signature functions, the same ones', () => {
  const names = Object.keys(only).sort()
  assert.deepEqual(names, ['FACTS_LISTED', 'FACTS_SHOWN', 'VERIFIER_SECRET_LENGTH', 'checkSignature', 'factsNumber', 'newFact', 'readSignature', 'signPerson', 'signaturePath', 'verifierKey'])
  for (const name of names) assert.equal((only as Record<string, unknown>)[name], (main as Record<string, unknown>)[name], name)
})

test('the signature entry loads no proving library; the main entry does', () => {
  const proving = (urls: string[]) => urls.filter((url) => /snarkjs|ffjavascript|circom_runtime|fastfile/.test(url))
  assert.deepEqual(proving(loaded(join(here, '../src/signature-only.ts'))), [])
  assert.notDeepEqual(proving(loaded(join(here, '../src/index.ts'))), [])
})
