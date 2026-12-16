// Failing with a code: hosts' HostError, with hosts' codes or conversations' own.

import { type Code, HostError } from '@foundationforest/hosts'
import type { ConversationCode } from './codes.ts'

/** Throw HostError with `code`: hosts' or conversations' own. */
export function fail(code: Code | ConversationCode, message: string): never {
  throw new HostError(code, message)
}
