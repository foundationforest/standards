// The error codes conversations adds to hosts' (README.md marks each in brackets): what a check
// throws in HostError, and what a host answers a refusal with. Each is listed once, in the order
// README.md first marks it. No imports, so an app, a browser's included, takes this file alone.

export const CONVERSATION_CODES = [
  // Taking a knock in
  'closed',
  'count',
  // Raising a flag
  'unknown',
] as const

export type ConversationCode = (typeof CONVERSATION_CODES)[number]
