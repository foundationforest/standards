// The one error every check throws: a code a host answers with, and why. A package built on this one
// throws it with codes of its own too (hosts/conversations/), so its code is any text, hosts' by default.

import type { Code } from './codes.ts'

export class HostError<C extends string = Code> extends Error {
  readonly code: C
  constructor(code: C, message: string) {
    super(message)
    this.name = 'HostError'
    this.code = code
  }
}

export function fail(code: Code, message: string): never {
  throw new HostError(code, message)
}
