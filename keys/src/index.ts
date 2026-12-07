// Forest keys: the seed, and everything the recipe derives from it. Runs in a browser or in Node,
// and talks to nothing. See README.md.

export { SEED_LENGTH, TEXT, TEXT_HASH_LENGTH, hkdf, textHash } from './recipe.ts'
export { WORD_COUNT, exportWords, importWords, newSeed } from './words.ts'
export { PROFILE_ID_LENGTH, PROOF_SECRET_LENGTH, profileId, profileIdBytes, proofNumber, proofSecret, verifierNumber } from './profile.ts'
export { FINGERPRINT_LENGTH, MAIN_PUBLIC_KEY_LENGTH, MAIN_SIGNATURE_LENGTH, checkMain, fingerprintOf, mainKey, signMain, type MainKey } from './main.ts'
export {
  ACCESS_SECRET_LENGTH,
  ENCRYPTION_KEY_LENGTH,
  SIGNING_KEY_LENGTH,
  SMALL_KEY_LENGTH,
  SMALL_SIGNATURE_LENGTH,
  accessKey,
  accessKeyFrom,
  check,
  checkSmall,
  newAccessKeyId,
  sign,
  signSmall,
  type AccessKey,
} from './access.ts'
export { KEY_LENGTH, SLOT_LENGTH, lock, lockWith, newKey, open, openWith } from './lock.ts'
export { KNOCK_SECRET_LENGTH, folderKey, knockKey, knockKeyFrom, type KnockKey } from './counted.ts'
export { BN254_R, PROOF_LENGTH, checkMainKeyProof, mainKeyProof, type Artifacts, type MainKeyProof } from './proof.ts'
// A Groth16 proof as its 256 bytes, for any proof spelled the same way.
export { BN254_P, proofBytes, proofFromBytes, type SnarkjsProof } from './proof.ts'
