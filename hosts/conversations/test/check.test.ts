// The host check with conversations, run against conversations' test host (src/test-host.ts): every
// check passes, and again with the same seed. Against a host that charges for every write, or
// refuses a folder coming back, as the host API lets it choose, nothing fails, and given its payment,
// every check runs; a host that answers a file read with a redirect a reader can follow passes; a
// busy one fails nothing. Against hosts that break the host API, the check says which promise broke.
// hosts/test/check.test.ts covers hosts' own checks.

import assert from 'node:assert/strict'
import { type IncomingMessage, type ServerResponse, createServer } from 'node:http'
import { describe, test } from 'node:test'
import { checker, hostChecks } from '@foundationforest/hosts/check'
import { type HostCheck, checkHost, conversationChecks } from '../src/check.ts'
import type { TestHost } from '../src/test-host.ts'
import { PROFILE_PATH, type Payment, type Result, hostsOf, isNewer, keysOf, readEntry, readKnocksRequest, splitEntries, splitUnits } from './lib.ts'
import { startHost } from './helpers.ts'

const statuses = (results: HostCheck[]) => results.map((r) => `${r.status}: ${r.name}${r.why ? `. ${r.why}` : ''}`)
const failed = (results: HostCheck[]) => results.filter((r) => r.status === 'failed').map((r) => r.name)
const named = (start: string) => (r: HostCheck) => r.name.startsWith(start)
const CHECKS = 16

/** What the charging host below takes as paid: its own business, here one word. */
const PAID = 'paid'
const pay: Payment = () => PAID
const unpaid = { ok: false, error: 'refused', message: 'pay this host' }

/** A host that charges for every write, by its own choice: never for a profile entry of a folder it holds. */
function charge(h: TestHost) {
  const [accept, upload, addItems, leaveKnocks] = [h.accept.bind(h), h.upload.bind(h), h.addItems.bind(h), h.leaveKnocks.bind(h)]
  h.accept = async (bytes, payment) => {
    const out: Result[] = []
    for (const [i, one] of splitEntries(bytes).entries()) {
      let free = false
      try {
        const e = readEntry(one)
        free = e.fields.path === PROFILE_PATH && h.holds(e.fields.folder)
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

describe('the host check, with conversations', () => {
  test('the test host passes every check, and again with the same seed', async () => {
    const h = await startHost()
    try {
      const seed = crypto.getRandomValues(new Uint8Array(32))
      for (let run = 0; run < 2; run++) {
        const results = await checkHost(h.url, { seed })
        assert.equal(results.length, CHECKS)
        assert.ok(results.every((r) => r.status === 'ok'), statuses(results).join('\n'))
      }
    } finally {
      await h.close()
    }
  })

  test('a host that charges for every write fails nothing, and given its payment every check runs: each run joins again', async () => {
    const h = await startHost()
    charge(h)
    try {
      const fresh = await checkHost(h.url)
      assert.deepEqual(failed(fresh), [], statuses(fresh).join('\n'))
      assert.ok(fresh.every((r) => r.status === 'unchecked'), 'a folder joined unpaid')
      const seed = crypto.getRandomValues(new Uint8Array(32))
      const joined = await checkHost(h.url, { seed, payment: pay })
      assert.ok(joined.every((r) => r.status === 'ok'), statuses(joined).join('\n'))
      const held = await checkHost(h.url, { seed })
      assert.deepEqual(failed(held), [], statuses(held).join('\n'))
      assert.ok(held.every((r) => r.status === 'unchecked'), statuses(held).join('\n'))
    } finally {
      await h.close()
    }
  })

  test('a host that refuses a folder coming back fails nothing: every check after the folder left stops, unchecked, saying why', async () => {
    const h = await startHost()
    const accept = h.accept.bind(h)
    h.accept = async (bytes, payment) => {
      const out: Result[] = []
      for (const [i, one] of splitEntries(bytes).entries()) {
        let coming = false
        try {
          const e = readEntry(one)
          const had = h.held(e.fields.folder).find((held) => held.fields.path === PROFILE_PATH)
          coming = e.fields.path === PROFILE_PATH && had !== undefined && isNewer(e, had) && !h.holds(e.fields.folder) && hostsOf(e.fields.body).includes(h.origin)
        } catch {
          // What does not check is refused by the host API, before any choice.
        }
        out.push(coming ? { i, ok: false, error: 'refused', message: 'no coming back here' } : { ...(await accept(one, payment))[0]!, i })
      }
      return out
    }
    try {
      const results = await checkHost(h.url)
      assert.deepEqual(failed(results), [], statuses(results).join('\n'))
      const left = results.findIndex(named('keeps only the profile entry of a folder that left'))
      assert.ok(results.slice(0, left).every((r) => r.status === 'ok'), statuses(results).join('\n'))
      assert.ok(results.slice(left + 1).every((r) => r.status === 'unchecked' && r.why!.startsWith('the folder check/b did not come back')), statuses(results).join('\n'))
    } finally {
      await h.close()
    }
  })

  test('a host that answers a file read with a redirect passes, while a reader can follow it; a redirect to http off loopback fails each check that reads a file', async () => {
    const h = await startHost()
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
      assert.deepEqual(failed(broken), [6, 7, 10].map((i) => broken[i]!.name))
      assert.ok(named('takes a file’s bytes')(broken[6]!) && named('keeps only the profile entry of a folder that left')(broken[7]!) && named('takes a locked file')(broken[10]!))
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
      assert.deepEqual(unchecked.map((r) => r.name), [6, 7, 10, 11].map((i) => results[i]!.name), statuses(results).join('\n'))
      assert.ok(named('takes a locked file')(results[10]!) && named('takes a knock')(results[11]!))
      assert.ok(unchecked.every((r) => /503/.test(r.why ?? '')))
    } finally {
      await h.close()
    }
  })

  test('conversationChecks runs after hosts’ checks, with the same checker; run alone, each of its eight is unchecked, since hosts’ first check starts the folders', async () => {
    const h = await startHost()
    try {
      const alone = await checker(h.url)
      if (!('run' in alone)) return assert.fail(statuses(alone).join('\n'))
      await conversationChecks(alone)
      assert.equal(alone.results.length, CHECKS / 2)
      assert.ok(alone.results.every((r) => r.status === 'unchecked'), statuses(alone.results).join('\n'))
      const after = await checker(h.url)
      if (!('run' in after)) return assert.fail(statuses(after).join('\n'))
      await hostChecks(after)
      await conversationChecks(after)
      assert.equal(after.results.length, CHECKS)
      assert.ok(after.results.every((r) => r.status === 'ok'), statuses(after.results).join('\n'))
    } finally {
      await h.close()
    }
  })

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
    ['keeps a folder’s knocks after it leaves', (h) => {
      ;(h as unknown as { dropped: (folder: string) => void }).dropped = () => {}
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
