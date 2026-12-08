// Hosts: taking an entry in, step by step with its code; what a host drops; the rule that a host
// takes entries only for a folder that names it; and the host API over HTTP, read through the client.

import assert from 'node:assert/strict'
import { after, before, describe, test } from 'node:test'
import { MAIN_SIGNATURE_LENGTH, sign } from '@foundationforest/keys'
import { concat } from '../src/bytes.ts'
import { readAll, readFolder, readPage, write } from '../src/client.ts'
import { type Entry, type Fields, entry, signEntry } from '../src/entry.ts'
import { endKey } from '../src/notes.ts'
import { viewFolder } from '../src/view.ts'
import { FOLDER, HOST, HOST_B, LAPTOP, MINUTE, PHONE, T0, asLaptop, asPhone, laptop, listed, listingBody, main, profile, profileBody } from './fixtures.ts'
import { Clock, give, startHost, taken } from './helpers.ts'
import { TestHost } from '../src/test-host.ts'

const host = (origin = HOST) => new TestHost({ now: () => T0 + MINUTE, origin })
const ids = (es: Entry[]) => es.map((e) => e.id).sort()
const p0 = profile(profileBody('calculus', { keys: [listed(['write']), listed(['read'], laptop, LAPTOP)] }), T0)

describe('taking an entry in', () => {
  test("a profile entry: the folder's main key signed it, it is newer than the one held, and it goes forward", async () => {
    const h = host()
    const forged = signEntry({ ...p0.fields, time: T0 + 1 } as Fields, new Uint8Array(0), () => new Uint8Array(MAIN_SIGNATURE_LENGTH))
    assert.deepEqual(await give(h, forged), ['signature'])
    await taken(h, p0)
    assert.equal((await h.accept(p0.bytes))[0]!.message, 'already here')
    const older = profile(profileBody('older', { keys: [listed(['write'])] }), T0 - 1)
    assert.deepEqual(await give(h, older), ['older'])
    const backward = profile(profileBody('calculus', { keys: [listed(['write'])] }), T0 + 1)
    assert.deepEqual(await give(h, backward), ['backward'], 'the laptop is no longer listed')
    assert.deepEqual(await give(h, entry(asPhone, 'listing/a', listingBody('a'), T0 + 12 * MINUTE)), ['future'], 'more than ten minutes ahead of the host clock')
  })

  test('any other entry: its folder names this host, its key is listed with write and has not ended, it signed, and it would become current', async () => {
    const h = host()
    const listing = entry(asPhone, 'listing/a', listingBody('a'), T0)
    assert.deepEqual(await give(h, listing), ['elsewhere'], 'no profile entry here')
    await taken(h, p0)
    assert.deepEqual(await give(h, entry(asLaptop, 'listing/a', listingBody('a'), T0)), ['unlisted'], 'read is not write')
    const claimed = signEntry({ ...entry(asLaptop, 'listing/b', listingBody('b'), T0).fields }, new Uint8Array(0), (bytes) => sign(laptop, bytes))
    assert.deepEqual(await give(h, claimed), ['unlisted'])
    const forged = signEntry({ ...listing.fields, path: 'listing/c' }, new Uint8Array(0), (bytes) => sign(laptop, bytes))
    assert.deepEqual(await give(h, forged), ['signature'], "the laptop's key signed what names the phone's")
    await taken(h, listing)
    assert.deepEqual(await give(h, entry(asPhone, 'listing/a', listingBody('older'), T0 - 1)), ['older'])
    assert.deepEqual(await give(h, entry(asPhone, 'listing/a', listingBody('newer'), T0 + 1)), ['ok'])
    assert.equal(h.held(FOLDER).length, 2, 'the replaced version is dropped')
  })

  test('a host takes nothing an ended key signs, whatever its date: what it wrote reaches a new host only when a live key writes it again', async () => {
    const h = host()
    const both = profileBody('calculus', { keys: [listed(['write']), listed(['write'], laptop, LAPTOP)] })
    const listing = entry(asPhone, 'listing/a', listingBody('a'), T0)
    await taken(h, profile(both, T0), listing)
    const ended = profile(await endKey(main.secret, both, PHONE, T0 + 5), T0 + 5)
    await taken(h, ended)
    assert.deepEqual(ids(h.held(FOLDER)), ids([ended, listing]), 'it wrote this before it ended: it stays')
    assert.deepEqual(await give(h, entry(asPhone, 'listing/b', listingBody('b'), T0 + 1)), ['unlisted'], 'dated before its end, signed by an ended key')
    const fresh = host()
    await taken(fresh, ended)
    assert.deepEqual(await give(fresh, listing), ['unlisted'])
    const again = entry(asLaptop, 'listing/a', listing.fields.body!, T0 + 6)
    await taken(fresh, again)
  })

  test('what a host drops: a delete at profile drops all else; a later start drops what is dated before it; an earlier end drops what came after it', async () => {
    const h = host()
    const keys = [listed(['write']), listed(['write'], laptop, LAPTOP)]
    const a = entry(asPhone, 'listing/a', listingBody('a'), T0 + 1)
    const b = entry(asPhone, 'listing/b', listingBody('b'), T0 + 3)
    const c = entry(asLaptop, 'listing/c', listingBody('c'), T0 + 4)
    await taken(h, profile(profileBody('x', { keys }), T0), a, b, c)
    // The phone was stolen at T0 + 2: the owner ends it there, and what it wrote after is dropped.
    const ended = profile(profileBody('x', { keys: [{ ...keys[0]!, end: T0 + 2 }, keys[1]!] }), T0 + 5)
    await taken(h, ended)
    assert.deepEqual(ids(h.held(FOLDER)), ids([ended, a, c]))
    const started = profile(profileBody('x', { keys: [{ ...keys[0]!, end: T0 + 2 }, keys[1]!], extra: { start: T0 + 4 } }), T0 + 6)
    await taken(h, started)
    assert.deepEqual(ids(h.held(FOLDER)), ids([started, c]))
    const del = profile(null, T0 + 7)
    await taken(h, del)
    assert.deepEqual(ids(h.held(FOLDER)), [del.id], 'the delete stays')
    assert.deepEqual(await give(h, entry(asLaptop, 'listing/d', listingBody('d'), T0 + 8)), ['elsewhere'])
  })
})

describe('a host takes entries only for a folder whose profile entry there names it', () => {
  test('an old profile entry planted at a fresh host does not name it: nothing else gets in', async () => {
    const atB = profile(profileBody('calculus', { hosts: [HOST_B], keys: [listed(['write'])] }), T0)
    const fresh = host(HOST)
    await taken(fresh, atB)
    assert.deepEqual(await give(fresh, entry(asPhone, 'listing/a', listingBody('a'), T0)), ['elsewhere'])
  })

  test('a host the folder has left takes its new profile entry, and nothing new besides', async () => {
    const h = host(HOST)
    await taken(h, p0)
    const left = profile(profileBody('calculus', { hosts: [HOST_B], keys: [listed(['write']), listed(['read'], laptop, LAPTOP)] }), T0 + 1)
    await taken(h, left)
    assert.deepEqual(await give(h, entry(asPhone, 'listing/a', listingBody('a'), T0 + 2)), ['elsewhere'])
  })
})

describe('the host API over HTTP', () => {
  const clock = new Clock(T0 + MINUTE)
  let h1: TestHost
  let h2: TestHost
  before(async () => {
    ;[h1, h2] = await Promise.all([startHost({ now: clock.now }), startHost({ now: clock.now })])
  })
  after(async () => Promise.all([h1.close(), h2.close()]))

  test('write a folder to two hosts; a reader that knows one finds the other; only the paths asked, and the profile entry', async () => {
    const urls = [h1.url, h2.url]
    const p = profile(profileBody('calculus', { hosts: urls, keys: [listed(['write'])] }), T0)
    const es = [p, entry(asPhone, 'listing/maths', listingBody('30'), T0), entry(asPhone, 'review/1', listingBody('good'), T0)]
    for (const outcome of await write(urls, es)) assert.ok(outcome.status === 200 && outcome.results.every((r) => r.ok), JSON.stringify(outcome))
    // h2 alone is missing an update: the reader finds h1 through the profile entry, and the update with it.
    const update = entry(asPhone, 'listing/maths', listingBody('35'), T0 + 1)
    await write([h1.url], [update])
    const v = await readFolder([h2.url], FOLDER, clock.now())
    assert.deepEqual(v.failed, [])
    assert.deepEqual(v.hosts, urls)
    assert.equal(v.current.get('listing/maths')?.id, update.id)
    assert.deepEqual([...v.current.keys()].sort(), ['listing/maths', 'profile', 'review/1'])
    const listings = await readFolder([h1.url], FOLDER, clock.now(), { paths: ['listing'] })
    assert.deepEqual([...listings.current.keys()].sort(), ['listing/maths', 'profile'])
    assert.equal((await readAll(h1.url)).entries.length, 3, 'the feed: every entry the host holds')
  })

  test('pages: a host chooses its size; the reader follows the cursor; an empty page ends it', async () => {
    h1.page = 1
    try {
      const first = await readPage(h1.url, { folder: FOLDER })
      assert.equal(first.entries.length, 1)
      const all = await readAll(h1.url, { folder: FOLDER })
      assert.equal(all.entries.length, 3)
    } finally {
      h1.page = Infinity
    }
  })

  test('a reader skips an entry larger than it takes, unread, and takes the rest', async () => {
    const page = await readPage(h1.url, { folder: FOLDER, maxBytes: 10_000 })
    assert.deepEqual(page.refused.map((r) => r.reason), ['size'], "the profile entry is over 17 KB, its main key's signature alone")
    assert.equal(page.entries.length, 2)
  })

  test('a read with a field the host does not know, or no folder, is answered 400; a request whose blocks do not add up, 400', async () => {
    const post = (path: string, body: string | Uint8Array) => fetch(`${h1.url}${path}`, { method: 'POST', body: typeof body === 'string' ? body : new Blob([new Uint8Array(body)]) })
    assert.equal((await post('/v1/folder', JSON.stringify({ folder: FOLDER, extra: 1 }))).status, 400)
    assert.equal((await post('/v1/folder', JSON.stringify({ after: 0 }))).status, 400)
    assert.equal((await post('/v1/folder', JSON.stringify({ folder: FOLDER, paths: ['Bad'] }))).status, 400)
    assert.equal((await post('/v1/entries', Uint8Array.of(0, 0, 0, 9))).status, 400)
    assert.equal((await fetch(`${h1.url}/v1/folder`)).status, 405)
    assert.equal((await fetch(`${h1.url}/v1/nothing`)).status, 404)
  })

  test('a write reads the status first: a 413, or one batch result, splits the request in halves, each paid for with its own bytes', async () => {
    const es = [entry(asPhone, 'listing/x', listingBody('x'), T0 + 2), entry(asPhone, 'listing/y', listingBody('y'), T0 + 2)]
    const sent: Array<{ size: number; payment: string | null }> = []
    const tooBig: typeof fetch = async (input, init) => {
      const body = new Uint8Array(await (init!.body as Blob).arrayBuffer())
      sent.push({ size: body.length, payment: new Headers(init!.headers).get('forest-payment') })
      if (body.length > Math.max(...es.map((e) => e.bytes.length))) return new Response('', { status: 413 })
      return fetch(input, { ...init, body: new Blob([body]) })
    }
    const [outcome] = await write([h1.url], es, { fetch: tooBig, payment: (_, body) => `paid ${body.length}` })
    assert.deepEqual(outcome!.results.map((r) => [r.i, r.ok]), [[0, true], [1, true]])
    assert.deepEqual(sent.map((s) => s.payment), [`paid ${concat(...es.map((e) => e.bytes)).length}`, `paid ${es[0]!.bytes.length}`, `paid ${es[1]!.bytes.length}`])
  })

  test('a host that serves forged or broken entries cannot change what a reader shows; one that fails is skipped and named', async () => {
    const good = (await readAll(h1.url, { folder: FOLDER })).entries
    const maths = good.find((e) => e.fields.path === 'listing/maths')!
    // A newer version of the listing, signed by a key that is listed without write.
    const forged = signEntry({ ...maths.fields, time: T0 + 50, body: { about: 'free' } }, new Uint8Array(0), (bytes) => sign(laptop, bytes))
    const serving = (bytes: Uint8Array): typeof fetch => async () => new Response(new Blob([new Uint8Array(bytes)]), { headers: { 'forest-cursor': '1' } })
    const page = await readPage('https://liar.example', { folder: FOLDER, fetch: serving(concat(...good.map((e) => e.bytes), forged.bytes)) })
    assert.equal(page.entries.length, good.length + 1, 'it reads; its signature is checked in the view')
    assert.equal(viewFolder(FOLDER, page.entries, clock.now()).current.get('listing/maths')?.id, maths.id)
    await assert.rejects(readPage('https://liar.example', { folder: FOLDER, fetch: serving(concat(maths.bytes, Uint8Array.of(0, 0, 0, 5, 1))) }), /ends inside a row/)
    const v = await readFolder([h1.url, 'http://127.0.0.1:9'], FOLDER, clock.now())
    assert.deepEqual(v.failed.map((f) => f.host), ['http://127.0.0.1:9'])
    assert.equal(v.current.get('listing/maths')?.id, maths.id)
  })
})
