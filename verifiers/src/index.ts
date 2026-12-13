// Forest verifiers: what any verifier follows, and the two proofs a person makes from its
// signature. Runs in a browser or in Node, and talks to nothing. See README.md.

export { VERIFIER_SECRET_LENGTH, pointOf, verifierKey, type Point, type VerifierKey } from './key.ts'
export { checkSignature, readSignature, signPerson, signaturePath, type VerifierSignature } from './signature.ts'
export { FACTS_LISTED, FACTS_SHOWN, factsNumber, newFact, type Fact, type ShownFact } from './list.ts'
export {
  VERIFICATION_PATH,
  VERIFICATION_VERSION,
  checkVerificationProof,
  checkVerificationProofFor,
  madeForOf,
  verificationProof,
  verificationProofFor,
  type UnknownVersion,
  type VerificationBody,
  type VerificationProofBody,
  type Verified,
} from './verification.ts'
export { FACTS_VERSION, checkFactsProof, factsProof, type FactsProofBody } from './facts.ts'
export { type Artifacts } from './proof.ts'
