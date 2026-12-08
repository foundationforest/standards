// The host check, run against the test host (src/test-host.ts): every check passes, and again with
// the same seed. Against a host that charges to join or for every write, or takes only small
// entries, as the host API lets a host choose, nothing fails, and given a seed whose folders it holds
// and the payment it asks for, every check runs; so does one that answers a file read with a
// redirect a reader can follow. Against hosts that break the host API, the check says which promise
// broke.

import assert from 'node:assert/strict'
import { type IncomingMessage, type ServerResponse, createServer } from 'node:http'
import { describe, test } from 'node:test'
import { mainKey } from '@foundationforest/keys'
import { CHECK_LABELS, type HostCheck, checkHost } from '../src/check.ts'
import type { Payment, Result } from '../src/client.ts'
import { type Entry, PROFILE_PATH, folderIdOf, readEntry, splitEntries } from '../src/entry.ts'
import { readKnocksRequest } from '../src/knocks.ts'
import { keysOf } from '../src/profile.ts'
import { splitUnits } from '../src/signed.ts'
import { startHost } from './helpers.ts'
import type { TestHost } from '../src/test-host.ts'

const statuses = (results: HostCheck[]) => results.map((r) => `${r.status}: ${r.name}${r.why ? `. ${r.why}` : ''}`)
const failed = (results: HostCheck[]) => results.filter((r) => r.status === 'failed').map((r) => r.name)
const named = (start: string) => (r: HostCheck) => r.name.startsWith(start)
const CHECKS = 15

/** What the charging host below takes as paid: its own business, here one word. */
const PAID = 'paid'
const pay: Payment = () => PAID
const unpaid = { ok: false, error: 'refused', message: 'pay this host' }

/**
 * A host that charges for every write, as the host API lets it: by its own choice, so never for a
 * profile entry of a folder it holds, unless `always`, which breaks the host API.
 */
function charge(h: TestHost, always = false) {
  const [accept, upload, addItems, leaveKnocks] = [h.accept.bind(h), h.upload.bind(h), h.addItems.bind(h), h.leaveKnocks.bind(h)]
  h.accept = async (bytes, payment) => {
    const out: Result[] = []
    for (const [i, one] of splitEntries(bytes).entries()) {
      let free = false
      try {
        const e = readEntry(one)
        free = !always && e.fields.path === PROFILE_PATH && h.held(e.fields.folder).some((held) => held.fields.path === PROFILE_PATH)
      } catch {
        // What does not check is refused by the host API, before any choice.
      }
      out.push(payment === PAID || free ? { ...(await accept(one))[0]!, i } : { i, ...unpaid })
    }
    return out
  }
  h.upload = async (name, type, bytes, payment) => (payment === PAID ? upload(name, type, bytes) : unpaid)
  h.addItems = async (bytes, payment) => (payment === PAID ? addItems(bytes) : splitUnits(bytes, 2).map((_, i) => ({ i, ...unpaid })))
  h.leaveKnocks = async (bytes, payment) => (payment === PAID ? leaveKnocks(bytes) : splitUnits(bytes, 2).map((_, i) => ({ i, ...unpaid })))
}

/** The check's folders' profile entries the host holds, by label. */
async function checkProfiles(h: TestHost, seed: Uint8Array): Promise<Entry[]> {
  return Promise.all(CHECK_LABELS.map(async (label) => h.held(folderIdOf((await mainKey(seed, label)).publicKey)).find((e) => e.fields.path === PROFILE_PATH)!))
}

describe('the host check', () => {
  test('the test host passes every check, and again with the same seed, its folders held, their profile entries listing no more keys', async () => {
    const h = await startHost()
    try {
      const seed = crypto.getRandomValues(new Uint8Array(32))
      const listed: number[][] = []
      for (let run = 0; run < 2; run++) {
        const results = await checkHost(h.url, { seed })
        assert.equal(results.length, CHECKS)
        assert.ok(results.every((r) => r.status === 'ok'), statuses(results).join('\n'))
        listed.push((await checkProfiles(h, seed)).map((e) => keysOf(e.fields.body).length))
      }
      assert.deepEqual(listed[1], listed[0], 'a run with the same seed left more keys listed')
      assert.deepEqual(failed(await checkHost(h.url.replace('http', 'ftp'))), ['the host is an origin'])
    } finally {
      await h.close()
    }
  })

  test('a host that charges for every write fails nothing; given a seed whose folders it holds and its payment, every check runs', async () => {
    const h = await startHost()
    charge(h)
    try {
      const fresh = await checkHost(h.url)
      assert.deepEqual(failed(fresh), [], statuses(fresh).join('\n'))
      assert.ok(fresh.every((r) => r.status === 'unchecked'), 'a folder joined unpaid')
      const seed = crypto.getRandomValues(new Uint8Array(32))
      const joined = await checkHost(h.url, { seed, payment: pay })
      assert.ok(joined.every((r) => r.status === 'ok'), statuses(joined).join('\n'))
      // Held, unpaid: what the host charges for stops a check, and nothing fails.
      const held = await checkHost(h.url, { seed })
      assert.deepEqual(failed(held), [], statuses(held).join('\n'))
      assert.ok(held.some((r) => r.status === 'unchecked'))
      const again = await checkHost(h.url, { seed, payment: pay })
      assert.ok(again.every((r) => r.status === 'ok'), statuses(again).join('\n'))
    } finally {
      await h.close()
    }
  })

  test('a host that charges for a profile entry of a folder it holds fails the check that a person can always update, even given its payment', async () => {
    const h = await startHost()
    charge(h, true)
    try {
      assert.deepEqual(failed(await checkHost(h.url, { payment: pay })), ['takes a newer profile entry for a folder it holds, unpaid, so a person can always update, and refuses one that goes backward'])
    } finally {
      await h.close()
    }
  })

  test('a host that takes only small entries fails nothing', async () => {
    const h = await startHost()
    const CAP = 10_000
    const accept = h.accept.bind(h)
    h.accept = async (bytes) => (bytes.length > CAP ? splitEntries(bytes).map((_, i) => ({ i, ok: false, error: 'size', message: `at most ${CAP} bytes` })) : accept(bytes))
    try {
      const results = await checkHost(h.url)
      assert.deepEqual(failed(results), [], statuses(results).join('\n'))
      assert.ok(results.some((r) => r.status === 'unchecked' && /size/.test(r.why ?? '')), 'a profile entry is larger than the cap')
    } finally {
      await h.close()
    }
  })

  test('a host that answers a file read with a redirect passes, while a reader can follow it; a redirect to http off loopback fails both file checks', async () => {
    const h = await startHost()
    // A front for the host: a file read is a redirect to `to`, and every other request passes to the host as it came.
    let to = h.url
    const front = createServer(async (req, res) => {
      const chunks: Uint8Array[] = []
      for await (const chunk of req) chunks.push(chunk as Uint8Array)
      if (req.method === 'GET' && req.url!.startsWith('/v1/files/')) return void res.writeHead(302, { location: `${to}${req.url}` }).end()
      const pass = (headers: Headers | NodeJS.Dict<string | string[]>, names: string[]) =>
        Object.fromEntries(
          names.flatMap((n) => {
            const value = headers instanceof Headers ? headers.get(n) : headers[n]
            return typeof value === 'string' ? [[n, value]] : []
          }),
        )
      const body = chunks.length ? new Blob(chunks as BlobPart[]) : undefined
      const out = await fetch(`${h.url}${req.url}`, { method: req.method, headers: pass(req.headers, ['content-type', 'forest-payment']), ...(body && { body }) })
      res.writeHead(out.status, pass(out.headers, ['content-type', 'forest-cursor'])).end(new Uint8Array(await out.arrayBuffer()))
    })
    await new Promise<void>((resolve) => front.listen(0, '127.0.0.1', resolve))
    const url = `http://127.0.0.1:${(front.address() as { port: number }).port}`
    h.origin = url
    try {
      const results = await checkHost(url)
      assert.ok(results.every((r) => r.status === 'ok'), statuses(results).join('\n'))
      to = 'http://example.com'
      const broken = await checkHost(url)
      assert.deepEqual(failed(broken), [broken[6]!.name, broken[9]!.name])
      assert.ok(named('takes a file’s bytes')(broken[6]!) && named('takes a locked file')(broken[9]!))
    } finally {
      front.closeAllConnections()
      await new Promise((resolve) => front.close(resolve))
      await h.close()
    }
  })

  test('a host busy now and then fails nothing: each check it answered 503 is unchecked, and the rest pass', async () => {
    const h = await startHost()
    // Busy for every file read, and once after it takes its first knock.
    const handle = (h as unknown as { handle: (req: IncomingMessage, res: ServerResponse) => Promise<void> }).handle.bind(h)
    ;(h as unknown as { handle: typeof handle }).handle = (req, res) => {
      if (req.method === 'GET' && req.url!.startsWith('/v1/files/')) h.busy = 0
      return handle(req, res)
    }
    const leaveKnocks = h.leaveKnocks.bind(h)
    let knocked = false
    h.leaveKnocks = async (bytes, payment) => {
      const out = await leaveKnocks(bytes, payment)
      if (!knocked && out.some((r) => r.ok)) [knocked, h.busy] = [true, 0]
      return out
    }
    try {
      const results = await checkHost(h.url)
      assert.deepEqual(failed(results), [], statuses(results).join('\n'))
      const unchecked = results.filter((r) => r.status === 'unchecked')
      assert.deepEqual(unchecked.map((r) => r.name), [results[6]!.name, results[9]!.name, results[10]!.name], statuses(results).join('\n'))
      assert.ok(named('takes a file’s bytes')(results[6]!) && named('takes a locked file')(results[9]!) && named('takes a knock')(results[10]!))
      assert.ok(unchecked.every((r) => /503/.test(r.why ?? '')))
    } finally {
      await h.close()
    }
  })

  type Knocks = Map<string, Map<string, unknown>>
  const broken: Array<[string, (h: TestHost) => void, string]> = [
    ['takes the same item again as a new one', (h) => {
      const addItems = h.addItems.bind(h)
      h.addItems = async (bytes) => {
        ;(h as unknown as { numbers: Map<string, number> }).numbers.clear()
        return addItems(bytes)
      }
    }, 'takes items'],
    ['takes a knock locked to an older knock key', (h) => {
      const leaveKnocks = h.leaveKnocks.bind(h)
      h.leaveKnocks = async (bytes) => (await leaveKnocks(bytes)).map((r) => (r.error === 'count' ? { i: r.i, ok: true } : r))
    }, 'takes a knock'],
    ['takes a list request by a key listed without read-conversations', (h) => {
      const knocksRequest = h.knocksRequest.bind(h)
      h.knocksRequest = (bytes, request) => {
        const r = knocksRequest(bytes, request)
        if ('value' in r || r.error !== 'unlisted') return r
        const asked = readKnocksRequest(bytes)
        const listed = keysOf(h.view(asked.value.folder).profile?.fields.body).some((k) => k.id === asked.value.key && k.end === undefined)
        return listed ? asked : r
      }
    }, 'lists a folder’s knocks'],
    ['lists a flagged knock whole again', (h) => {
      const listKnocks = h.listKnocks.bind(h)
      h.listKnocks = (folder, after) => {
        const out = listKnocks(folder, after)
        return { ...out, rows: out.rows.map((r) => ({ ...r, whole: true })) }
      }
    }, 'raises a flag'],
    ['keeps a folder’s knocks after a delete at its profile', (h) => {
      const accept = h.accept.bind(h)
      const knocks = (h as unknown as { knocks: Knocks }).knocks
      h.accept = async (bytes, payment) => {
        const before = new Map([...knocks].map(([folder, held]) => [folder, new Map(held)]))
        const out = await accept(bytes, payment)
        for (const [folder, held] of before) if (!knocks.has(folder)) knocks.set(folder, held)
        return out
      }
    }, 'drops a folder’s knocks'],
  ]
  for (const [what, breakIt, check] of broken) {
    test(`a host that ${what} fails the check for it`, async () => {
      const h = await startHost()
      breakIt(h)
      try {
        const results = await checkHost(h.url)
        assert.deepEqual(failed(results), results.filter(named(check)).map((r) => r.name), statuses(results).join('\n'))
        assert.equal(failed(results).length, 1)
      } finally {
        await h.close()
      }
    })
  }
})
