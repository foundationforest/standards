// The host check, against a host's origin: `npm run check-host -- https://host.example`. It runs
// hosts/'s checks, then the conversation, knock and flag checks. It writes to the host from two
// folders of a new seed; SEED, 64 hex characters, gives instead a seed whose folders under check/a
// and check/b each run uses again, so a host does not pile up check folders. Each check prints ok,
// unchecked (what the host refused by its own choice stopped it) or FAILED; it exits 1 if any
// failed. Every run joins (hosts/README.md, The host check), so a host that charges, to join or to
// write, calls checkHost from code, with its payment: a payment is a function of each request, which
// no flag here could spell.

import { hex } from '@scure/base'
import { checkHost } from '../src/check.ts'

const url = process.argv[2]
if (!url) {
  console.error('npm run check-host -- <the host’s origin>')
  process.exit(2)
}
const results = await checkHost(url, process.env.SEED ? { seed: hex.decode(process.env.SEED) } : {})
for (const r of results) console.log(`${r.status === 'failed' ? 'FAILED' : r.status}: ${r.name}${r.why ? `. ${r.why}` : ''}`)
process.exit(results.some((r) => r.status === 'failed') ? 1 : 0)
