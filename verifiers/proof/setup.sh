#!/usr/bin/env bash
# One circuit's setup, the verification proof's or the facts proof's. ONE party makes it: whoever
# runs this holds, for a moment, what it would take to make a false proof for that circuit. A
# public setup ceremony (many people contributing to the second phase, on the same first phase) is
# planned once the circuits stop changing.
#
#   npm ci && verifiers/proof/setup.sh verification    # circom 2.2.3 on PATH, or in CIRCOM
#   npm ci && verifiers/proof/setup.sh facts
#
# Phase 1 is public: PSE's Perpetual Powers of Tau, pinned by SHA-256, the same file as keys/'s.
# Phase 2 is one contribution: 64 random bytes drawn inside Node, never on a command line, to which
# snarkjs adds 64 more of its own. The script writes in proof/<circuit>/setup/ the proving key, the
# witness generator and verification-key.json, all committed, and setup.json, which pins every file
# by SHA-256; and src/<circuit>-key.ts, the verification key as a module. Running it again makes
# new keys, so their hashes and the contribution's change in setup.json: a new setup, which takes a
# new version name in src/. The compiled circuit's, the r1cs and the wasm, stay the same, since
# circom gives the same bytes every time.
set -euo pipefail
cd "$(dirname "$0")/.."

NAME=${1:?verification or facts}
case "$NAME" in verification|facts) ;; *) echo "no circuit $NAME" >&2; exit 1 ;; esac
DIR=proof/$NAME/setup

PTAU=build/ppot_0080_16.ptau
PTAU_URL=https://pse-trusted-setup-ppot.s3.eu-central-1.amazonaws.com/pot28_0080/ppot_0080_16.ptau
PTAU_SHA256=ed3622a7c79b0b49aadd134ebbc5b77df8c8c59bccebdfd0d9bf2c1a51561cf9
CIRCOM_LINUX_SHA256=85342c7ff332d948df7c0c50ecf201e6129349aef550ce873f3c811b79fe53a3

node scripts/compile.ts "$NAME" --new

mkdir -p build
[ -f "$PTAU" ] || curl -sSfL -o "$PTAU" "$PTAU_URL"
echo "$PTAU_SHA256  $PTAU" | sha256sum -c -

npx snarkjs groth16 setup "build/$NAME.r1cs" "$PTAU" "build/${NAME}_0000.zkey"

CONTRIBUTION=$(NAME="$NAME" DIR="$DIR" node --input-type=module <<'JS'
import { randomBytes } from 'node:crypto'
import { zKey } from 'snarkjs'
const { NAME, DIR } = process.env
const hash = await zKey.contribute(`build/${NAME}_0000.zkey`, `${DIR}/${NAME}.zkey`, 'one party', randomBytes(64).toString('hex'))
console.log(Buffer.from(hash).toString('hex'))
process.exit(0) // snarkjs keeps worker threads alive
JS
)
rm "build/${NAME}_0000.zkey"

npx snarkjs zkey verify "build/$NAME.r1cs" "$PTAU" "$DIR/$NAME.zkey"
npx snarkjs zkey export verificationkey "$DIR/$NAME.zkey" "$DIR/verification-key.json"
cp "build/${NAME}_js/$NAME.wasm" "$DIR/$NAME.wasm"

NAME="$NAME" DIR="$DIR" CONTRIBUTION="$CONTRIBUTION" PTAU_URL="$PTAU_URL" PTAU_SHA256="$PTAU_SHA256" \
CIRCOM_LINUX_SHA256="$CIRCOM_LINUX_SHA256" node --input-type=module <<'JS'
import { createHash } from 'node:crypto'
import { readFileSync, writeFileSync } from 'node:fs'
import { r1cs } from 'snarkjs'

const e = process.env
const { NAME, DIR } = e
const pin = (path) => {
  const bytes = readFileSync(path)
  return { bytes: bytes.length, sha256: createHash('sha256').update(bytes).digest('hex') }
}
const lock = JSON.parse(readFileSync('../package-lock.json', 'utf8')).packages
const version = (name) => lock[`node_modules/${name}`].version
const libraries = { snarkjs: version('snarkjs'), circomlib: version('circomlib') }
if (NAME === 'facts') libraries['@zk-kit/binary-merkle-root.circom'] = version('@zk-kit/binary-merkle-root.circom')
const record = {
  note: 'Made by one party, by proof/setup.sh. Whoever ran it could make a false proof. A public setup ceremony is planned.',
  parties: 1,
  made: new Date().toISOString().slice(0, 10),
  circuit: { file: `${NAME}.circom`, constraints: (await r1cs.info(`build/${NAME}.r1cs`)).nConstraints },
  circom: { version: '2.2.3', linuxSha256: e.CIRCOM_LINUX_SHA256, flags: '--O2' },
  libraries,
  phase1: { what: "PSE's Perpetual Powers of Tau, up to 2^16 constraints", url: e.PTAU_URL, sha256: e.PTAU_SHA256 },
  phase2: { contributions: 1, contributionHash: e.CONTRIBUTION },
  r1cs: pin(`build/${NAME}.r1cs`),
  files: {
    [`${NAME}.zkey`]: pin(`${DIR}/${NAME}.zkey`),
    [`${NAME}.wasm`]: pin(`${DIR}/${NAME}.wasm`),
    'verification-key.json': pin(`${DIR}/verification-key.json`),
  },
}
writeFileSync(`${DIR}/setup.json`, JSON.stringify(record, null, 2) + '\n')
writeFileSync(
  `src/${NAME}-key.ts`,
  `// The ${NAME} proof's verification key, as snarkjs reads it: \`proof/${NAME}/setup/verification-key.json\`,
// value for value. A module rather than an import of the JSON file, so an app bundles it without
// reading a file. Written by proof/setup.sh; a test checks it is that file.

export const ${NAME.toUpperCase()}_PROOF_KEY = ${readFileSync(`${DIR}/verification-key.json`, 'utf8').trim()} as const
`,
)
console.log(JSON.stringify(record, null, 2))
process.exit(0)
JS
