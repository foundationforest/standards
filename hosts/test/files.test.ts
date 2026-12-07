// Files: named in an entry's text, uploaded after it, fetched by hash and checked, and served only
// while a current entry names them.

import assert from 'node:assert/strict'
import { after, before, test } from 'node:test'
import { utf8 } from '../src/bytes.ts'
import { fetchFile, getFile, upload, write } from '../src/client.ts'
import { entry } from '../src/entry.ts'
import { checkFiles, fileOf } from '../src/files.ts'
import { FOLDER, T0, asPhone, listed, listingBody, profile, profileBody } from './fixtures.ts'
import { startHost } from './helpers.ts'
import type { TestHost } from '../src/test-host.ts'

let h: TestHost
before(async () => {
  h = await startHost({ now: () => T0 + 60_000 })
})
after(() => h.close())

const code = (f: () => unknown) => {
  try {
    f()
  } catch (err) {
    return (err as { code?: string }).code
  }
  return 'ok'
}

test('a file goes up after the entry that names it, is fetched by its hash and checked, and goes when no current entry names it', async () => {
  const photo = utf8('a photo')
  const name = fileOf(photo, 'image/jpeg')
  assert.deepEqual((await upload([h.url], photo, 'image/jpeg'))[0]!.error, 'unnamed', 'no entry names it yet')
  await write([h.url], [profile(profileBody('x', { hosts: [h.url], keys: [listed(['write'])] }), T0), entry(asPhone, 'listing/a', listingBody('a'), T0, [name])])
  assert.equal((await upload([h.url], photo, 'image/png'))[0]!.error, 'shape', 'another type')
  assert.equal((await upload([h.url], photo, 'image/jpeg'))[0]!.ok, true)
  assert.equal((await upload([h.url], photo, 'image/jpeg'))[0]!.message, 'already here')
  assert.equal((await h.upload(name.sha256, 'image/jpeg', utf8('other b'))).error, 'hash')
  const got = await fetchFile([h.url], name.sha256)
  assert.deepEqual(got?.bytes, photo)
  assert.equal(got?.type, 'image/jpeg')
  await write([h.url], [entry(asPhone, 'listing/a', listingBody('a, no photo'), T0 + 1)])
  assert.equal(await fetchFile([h.url], name.sha256), null)
  assert.equal(h.view(FOLDER).current.get('listing/a')?.fields.files, undefined)
})

test("an entry's files: a list of at least one, each exactly its hash, type and size; a locked entry names locked files only", () => {
  const ok = { sha256: 'a'.repeat(64), type: 'image/jpeg', size: 3 }
  assert.equal(code(() => checkFiles([ok])), 'ok')
  for (const bad of [[], [{ ...ok, extra: 1 }], [{ ...ok, sha256: 'A'.repeat(64) }], [{ ...ok, type: 'JPEG' }], [{ ...ok, size: -1 }], {}]) assert.equal(code(() => checkFiles(bad)), 'files', JSON.stringify(bad))
  assert.equal(code(() => checkFiles([ok], true)), 'files')
  assert.equal(code(() => checkFiles([{ ...ok, type: 'application/octet-stream' }], true)), 'ok')
})

test('a file read follows at most three redirects, each through the fetch given, and only to https', async () => {
  const hops: string[] = []
  const redirecting = (to: (n: number) => string, limit: number): typeof fetch => async (input) => {
    hops.push(String(input))
    const n = hops.length
    return n <= limit ? new Response(null, { status: 302, headers: { location: to(n) } }) : new Response('bytes')
  }
  const signal = AbortSignal.timeout(5_000)
  assert.equal(await (await getFile('https://a.example/f', { signal, fetch: redirecting((n) => `https://b${n}.example/f`, 3) })).text(), 'bytes')
  hops.length = 0
  await assert.rejects(getFile('https://a.example/f', { signal, fetch: redirecting((n) => `https://b${n}.example/f`, 4) }), /after 3 redirects/)
  hops.length = 0
  await assert.rejects(getFile('https://a.example/f', { signal, fetch: redirecting(() => 'http://b.example/f', 1) }), /not https/)
})
