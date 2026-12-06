// Compile the main key proof's circuit and check it is the one its setup was made for.
//
//   npm run compile      # needs circom 2.2.3 on PATH, or its path in CIRCOM
//
// circom gives the same bytes every time for the same source, so the constraint system's and the
// witness generator's SHA-256 must equal the ones proof/setup/setup.json recorded. If they do not,
// the source changed and no longer matches the published files. The witness generator also carries
// the source's line numbers, for its error messages, so even a line added to a comment shows up
// here: a circuit does not change after its setup. `--new` only compiles, for setup.sh.

import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { mkdirSync, readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { dirname, join, relative } from 'node:path'
import { fileURLToPath } from 'node:url'

const CIRCOM_VERSION = '2.2.3'
const NAME = 'main-key'

const root = join(dirname(fileURLToPath(import.meta.url)), '..')
const circom = process.env.CIRCOM ?? 'circom'
const sha256 = (path: string) => createHash('sha256').update(readFileSync(path)).digest('hex')

const version = execFileSync(circom, ['--version'], { encoding: 'utf8' }).trim()
if (version !== `circom compiler ${CIRCOM_VERSION}`) {
  console.error(`need circom ${CIRCOM_VERSION}, found "${version}"`)
  process.exit(1)
}

// Compiled from the circuit's own directory, as its setup was.
const dir = join(root, 'proof')
// circomlib's templates, from the circuit's directory: npm installs it at the workspace's root.
const lib = relative(dir, join(dirname(createRequire(import.meta.url).resolve('circomlib/package.json')), 'circuits'))
mkdirSync(join(root, 'build'), { recursive: true })
execFileSync(circom, [`${NAME}.circom`, '--O2', '--r1cs', '--wasm', '-l', lib, '-o', relative(dir, join(root, 'build'))], {
  cwd: dir,
  stdio: ['ignore', 'inherit', 'inherit'],
})

const got = {
  r1cs: sha256(join(root, `build/${NAME}.r1cs`)),
  wasm: sha256(join(root, `build/${NAME}_js/${NAME}.wasm`)),
}
console.log(`${NAME}.r1cs: ${got.r1cs}\n${NAME}.wasm: ${got.wasm}`)

if (!process.argv.includes('--new')) {
  const setup = JSON.parse(readFileSync(join(dir, 'setup/setup.json'), 'utf8'))
  const want = { r1cs: setup.r1cs.sha256, wasm: setup.files[`${NAME}.wasm`].sha256 }
  if (got.r1cs !== want.r1cs || got.wasm !== want.wasm) {
    console.error(`${NAME}: not the circuit the setup was made for:\n  want r1cs ${want.r1cs}\n  want wasm ${want.wasm}`)
    process.exit(1)
  }
  console.log(`${NAME}: the circuit the setup was made for`)
}
