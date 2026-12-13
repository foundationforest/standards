// The package as an app imports it, by its name: the signature functions load no proving library,
// in Node and for a browser bundler; a proof loads it when one is made or checked. pointOf is the
// package's own.

import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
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

test('in Node: importing the package and signing and checking a signature loads no proving library', () => {
  const urls = loaded(`
    const { checkSignature, factsNumber, newFact, signPerson, verifierKey } = await import('@foundationforest/verifiers')
    const verifier = verifierKey(new Uint8Array(32).fill(7))
    const factList = [newFact('city', 'Lima')]
    const signature = signPerson(verifier, { name: 'verifier.example', number: 5n, facts: factsNumber(factList), factList })
    if (!checkSignature(signature)) throw new Error('not checked')`)
  assert.ok(urls.some((url) => url.includes('/verifiers/dist/')), 'the package, by its name')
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
  // bundler keeps for the signature functions never holds it.
  const dist = new URL('../dist/', import.meta.url)
  for (const file of ['index.js', 'key.js', 'signature.js', 'list.js', 'proof.js', 'verification.js', 'facts.js']) {
    const code = readFileSync(new URL(file, dist), 'utf8')
    const statics = [...code.matchAll(/^\s*(?:import|export)\b[^'"]*?from\s*['"]([^'"]+)['"]/gm)].map((m) => m[1]!)
    assert.deepEqual(statics.filter((s) => PROVING.test(s)), [], file)
  }
})

test('pointOf is the package’s own', async () => {
  const { pointOf, verifierKey } = await import('@foundationforest/verifiers')
  assert.equal(pointOf(verifierKey(new Uint8Array(32).fill(7)).key).length, 2)
})
