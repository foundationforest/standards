// Forest verifiers' signature functions alone: a verifier's key, its signature for a person's number,
// and the facts list under it. An app that only signs or checks a signature imports
// `@foundationforest/verifiers/signature` and loads no proving library (snarkjs, about 570 KB).
// Every name here is the same as the main entry's. See README.md.

export { VERIFIER_SECRET_LENGTH, verifierKey, type VerifierKey } from './key.ts'
export { checkSignature, readSignature, signPerson, signaturePath, type VerifierSignature } from './signature.ts'
export { FACTS_LISTED, FACTS_SHOWN, factsNumber, newFact, type Fact, type ShownFact } from './list.ts'
