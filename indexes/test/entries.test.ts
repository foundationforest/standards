// The package as an app imports it, by its name: writing and taking in a list loads no proving
// library, in Node and for a browser bundler; a proof loads it when one is made or checked.

import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { readFileSync, readdirSync } from 'node:fs'
import { test } from 'node:test'

const PROVING = /snarkjs|ffjavascript|circom_runtime|fastfile|wasmcurves|web-worker/

/** Every module a fresh Node loads to run `script`, an ES module importing the package by its name. */
function loaded(script: string): string[] {
  const run = `
    import { registerHooks } from 'node:module'
    const seen = []
    registerHooks({ resolve(specifier, context, next) { const r = next(specifier, context); seen.push(r.url); return r } })
    ${script}
    console.log(JSON.stringify(seen))`
  return JSON.parse(execFileSync(process.execPath, ['--disable-warning=ExperimentalWarning', '--input-type=module', '-e', run], { encoding: 'utf8' }).trim().split('\n').at(-1)!)
}

test('in Node: importing the package and writing and taking in a list loads no proving library', () => {
  const urls = loaded(`
    const { indexKey, listBytes, readList } = await import('@foundationforest/indexes')
    const { base58 } = await import('@scure/base')
    const index = indexKey(new Uint8Array(32).fill(7))
    const lines = [{ profileId: base58.encode(new Uint8Array(32).fill(1)), numbers: [1, 2, 3] }]
    const list = readList(listBytes(index, { kind: 'trust', lines, time: 1_700_000_000, days: 30 }), index.key)
    if (list.key !== index.key) throw new Error('not taken in')`)
  assert.ok(urls.some((url) => url.includes('/indexes/dist/')), 'the package, by its name')
  assert.deepEqual(urls.filter((url) => PROVING.test(url)), [])
})

test('in Node: checking a proof loads it', () => {
  // A proof's 256 bytes, all 0: refused, but checked by snarkjs, which loads to check it.
  const urls = loaded(`
    const { holds } = await import(${JSON.stringify(new URL('../dist/proof.js', import.meta.url).href)})
    await holds({}, [1n], 'A'.repeat(342)).catch(() => null)`)
  assert.notDeepEqual(urls.filter((url) => PROVING.test(url)), [], 'loaded once a proof is checked')
})

test('for a browser bundler: the package is free of side effects, and no module reaches snarkjs but by a load inside a function', () => {
  const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'))
  assert.equal(pkg.sideEffects, false, 'a bundler may drop any module an app does not use')
  // Every import a module of the package makes at its top: none of the proving library, so what a
  // bundler keeps for writing and taking in a list never holds it.
  const dist = new URL('../dist/', import.meta.url)
  const files = readdirSync(dist).filter((file) => file.endsWith('.js'))
  assert.ok(files.includes('proof.js') && files.includes('index.js'))
  for (const file of files) {
    const code = readFileSync(new URL(file, dist), 'utf8')
    const statics = [...code.matchAll(/^\s*(?:import|export)\b[^'"]*?from\s*['"]([^'"]+)['"]/gm)].map((m) => m[1]!)
    assert.deepEqual(statics.filter((s) => PROVING.test(s)), [], file)
  }
})
