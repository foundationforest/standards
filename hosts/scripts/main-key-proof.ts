// Makes test/main-key-proof.json: a real main key proof for keys/'s test seed (bytes 00 01 … 1f) and
// its profile tutoring/tutor, naming that profile's main key, made with keys/'s proving files
// (keys/proof/setup/). A proof is random, so it is made once and committed; proofs.test.ts checks
// it. Run it again only when keys/'s setup changes:
//
//   npm run main-key-proof

import { writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { mainKey, mainKeyProof, profileId } from '@foundationforest/keys'
import { base64urlnopad } from '@scure/base'

const here = dirname(fileURLToPath(import.meta.url))
const artifacts = { wasm: join(here, '../../keys/proof/setup/main-key.wasm'), zkey: join(here, '../../keys/proof/setup/main-key.zkey') }
const seed = Uint8Array.from({ length: 32 }, (_, i) => i)
const label = 'tutoring/tutor'

const main = await mainKey(seed, label)
const proof = await mainKeyProof(seed, label, main.publicKey, artifacts)
if (proof.id !== (await profileId(seed, label))) throw new Error('the proof names another profile id')
const out = {
  note: "A main key proof for keys/'s test seed and its profile tutoring/tutor, naming that profile's main key. Made by scripts/main-key-proof.ts.",
  label,
  profileId: proof.id,
  proofNumber: proof.proofNumber.toString(),
  proof: base64urlnopad.encode(proof.proof),
}
writeFileSync(join(here, '../test/main-key-proof.json'), JSON.stringify(out, null, 2) + '\n')
console.log(`wrote test/main-key-proof.json for ${label}, profile id ${proof.id}`)
await (globalThis as { curve_bn128?: { terminate(): Promise<void> } }).curve_bn128?.terminate()
