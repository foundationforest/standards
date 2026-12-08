// Every error code README.md marks in brackets: what a check throws in HostError, and what a host
// answers a refusal with. Each is listed once, under the README section that first marks it, in the
// README's order. No imports, so an app, a browser's included, takes this file alone.

export const CODES = [
  // Entries
  'key',
  // The profile entry
  'shape',
  'profile',
  // Access keys
  'unlisted',
  // Updates
  'backward',
  // Locked entries: a reader's, never a host's answer
  'locked',
  // Files
  'files',
  // Hosts
  'batch',
  'refused',
  // Hosts, taking an entry in
  'size',
  'canonical',
  'version',
  'path',
  'time',
  'body',
  'future',
  'signature',
  'older',
  'elsewhere',
  // Hosts, taking a file in
  'unnamed',
  'hash',
  // Hosts, taking a knock in
  'closed',
  'count',
  // Hosts, raising a flag
  'unknown',
] as const

export type Code = (typeof CODES)[number]
