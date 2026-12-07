// Proofs are entries, at paths whose first segment is `proof`, written by an access key with
// `write` like any other. The main key proof is here, at `proof/main-key`:
//
//   body: { proof: <256 bytes in base64url>, proofNumber: <decimal text> }
//
// It shows that whoever holds the proof secret behind the profile id the profile entry states named
// this folder's main key for it. A host checks no proof: a reader does, here, and so does an index.
// verifiers/ defines the verification proof, at `proof/verification/<key>`, one entry per verifier
// key. A reader ignores a path under `proof/` it does not know.

import { BN254_R, PROOF_LENGTH, TEXT, checkMainKeyProof, textHash, type MainKeyProof } from '@foundationforest/keys'
import { b64u, bytesOf, idBytesOf } from './bytes.ts'
import type { Body } from './entry.ts'
import { type View } from './view.ts'

/** Where the main key proof is. */
export const MAIN_KEY_PROOF_PATH = 'proof/main-key'

/** The main key proof's body, from what keys' mainKeyProof made. */
export function mainKeyProofBody(proof: Pick<MainKeyProof, 'proof' | 'proofNumber'>): Body {
  return { proof: b64u.encode(proof.proof), proofNumber: proof.proofNumber.toString() }
}

/** The profile a folder is, as a reader takes it. */
export type ShownProfile = { profileId: string; label: string; proofNumber: bigint }

/**
 * The profile id, label and proof number a folder shows, or null. They count only when the
 * current profile entry states `profileId` and `label`, the current entry at `proof/main-key`
 * counts and is no delete, and its proof checks (keys' checkMainKeyProof) for that profile id, its
 * proof number, the hash of `forest/profile/<label>`, and the folder id as the main key's
 * fingerprint.
 */
export async function profileOf(view: View): Promise<ShownProfile | null> {
  const body = view.profile?.fields.body
  const proofBody = view.current.get(MAIN_KEY_PROOF_PATH)?.fields.body
  if (!body || !proofBody || typeof body.profileId !== 'string' || typeof body.label !== 'string') return null
  const fingerprint = idBytesOf(view.folder)
  const proof = bytesOf(proofBody.proof, PROOF_LENGTH)
  const text = proofBody.proofNumber
  if (!fingerprint || !proof || typeof text !== 'string' || !/^(0|[1-9][0-9]{0,76})$/.test(text) || BigInt(text) >= BN254_R) return null
  const proofNumber = BigInt(text)
  const ok = await checkMainKeyProof({ id: body.profileId, proofNumber, textHash: textHash(TEXT.profile(body.label)), fingerprint, proof })
  return ok ? { profileId: body.profileId, label: body.label, proofNumber } : null
}
