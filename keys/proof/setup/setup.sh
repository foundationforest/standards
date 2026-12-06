#!/usr/bin/env bash
# The main key proof's setup. ONE party makes it: whoever runs this holds, for a moment, what it
# would take to make a false proof. A public setup ceremony (many people contributing to the second
# phase, on the same first phase) is planned once the circuits stop changing.
#
#   npm ci && keys/proof/setup/setup.sh    # circom 2.2.3 on PATH, or in CIRCOM
#
# Phase 1 is public: PSE's Perpetual Powers of Tau, pinned by SHA-256. Phase 2 is one contribution:
# 64 random bytes drawn inside Node, never on a command line, to which snarkjs adds 64 more of its
# own. The script writes here main-key.zkey, main-key.wasm and verification-key.json, all
# committed, and setup.json, which pins every file by SHA-256; and ../../src/verification-key.ts,
# the verification key as a module. Running it again makes new keys, the proving key and the
# verification key, so their hashes and the contribution's change in setup.json; the compiled
# circuit's, the r1cs and the wasm, stay the same, since circom gives the same bytes every time.
set -euo pipefail
cd "$(dirname "$0")/../.."

PTAU=proof/setup/ppot_0080_16.ptau
PTAU_URL=https://pse-trusted-setup-ppot.s3.eu-central-1.amazonaws.com/pot28_0080/ppot_0080_16.ptau
PTAU_SHA256=ed3622a7c79b0b49aadd134ebbc5b77df8c8c59bccebdfd0d9bf2c1a51561cf9
CIRCOM_LINUX_SHA256=85342c7ff332d948df7c0c50ecf201e6129349aef550ce873f3c811b79fe53a3

node scripts/compile.ts --new

[ -f "$PTAU" ] || curl -sSfL -o "$PTAU" "$PTAU_URL"
echo "$PTAU_SHA256  $PTAU" | sha256sum -c -

npx snarkjs groth16 setup build/main-key.r1cs "$PTAU" build/main-key_0000.zkey

CONTRIBUTION=$(node --input-type=module <<'JS'
import { randomBytes } from 'node:crypto'
import { zKey } from 'snarkjs'
const hash = await zKey.contribute('build/main-key_0000.zkey', 'proof/setup/main-key.zkey', 'one party', randomBytes(64).toString('hex'))
console.log(Buffer.from(hash).toString('hex'))
process.exit(0) // snarkjs keeps worker threads alive
JS
)
rm build/main-key_0000.zkey

npx snarkjs zkey verify build/main-key.r1cs "$PTAU" proof/setup/main-key.zkey
npx snarkjs zkey export verificationkey proof/setup/main-key.zkey proof/setup/verification-key.json
cp build/main-key_js/main-key.wasm proof/setup/main-key.wasm

CONTRIBUTION="$CONTRIBUTION" PTAU_URL="$PTAU_URL" PTAU_SHA256="$PTAU_SHA256" \
CIRCOM_LINUX_SHA256="$CIRCOM_LINUX_SHA256" node --input-type=module <<'JS'
import { createHash } from 'node:crypto'
import { readFileSync, writeFileSync } from 'node:fs'
import { r1cs } from 'snarkjs'

const e = process.env
const pin = (path) => {
  const bytes = readFileSync(path)
  return { bytes: bytes.length, sha256: createHash('sha256').update(bytes).digest('hex') }
}
const lock = JSON.parse(readFileSync('../package-lock.json', 'utf8')).packages
const version = (name) => lock[`node_modules/${name}`].version
const record = {
  note: 'Made by one party, by setup/setup.sh. Whoever ran it could make a false proof. A public setup ceremony is planned.',
  parties: 1,
  made: new Date().toISOString().slice(0, 10),
  circuit: { file: 'main-key.circom', constraints: (await r1cs.info('build/main-key.r1cs')).nConstraints },
  circom: { version: '2.2.3', linuxSha256: e.CIRCOM_LINUX_SHA256, flags: '--O2' },
  libraries: { snarkjs: version('snarkjs'), circomlib: version('circomlib') },
  phase1: { what: "PSE's Perpetual Powers of Tau, up to 2^16 constraints", url: e.PTAU_URL, sha256: e.PTAU_SHA256 },
  phase2: { contributions: 1, contributionHash: e.CONTRIBUTION },
  r1cs: pin('build/main-key.r1cs'),
  files: {
    'main-key.zkey': pin('proof/setup/main-key.zkey'),
    'main-key.wasm': pin('proof/setup/main-key.wasm'),
    'verification-key.json': pin('proof/setup/verification-key.json'),
  },
}
writeFileSync('proof/setup/setup.json', JSON.stringify(record, null, 2) + '\n')
writeFileSync(
  'src/verification-key.ts',
  `// The main key proof's verification key, as snarkjs reads it: \`proof/setup/verification-key.json\`,
// value for value. A module rather than an import of the JSON file, so an app bundles it without
// reading a file. Written by proof/setup/setup.sh; a test checks it is that file.

export const MAIN_KEY_VERIFICATION_KEY = ${readFileSync('proof/setup/verification-key.json', 'utf8').trim()} as const
`,
)
console.log(JSON.stringify(record, null, 2))
process.exit(0)
JS
