// Every error code README.md marks in brackets: what a check throws in HostError, what a host
// answers a refusal with, and what a client says of a host it could not reach. Each is listed once,
// under the README section that first marks it, in the README's order. A package built on hosts
// (hosts/conversations/) adds its own. No imports, so an app, a browser's included, takes this file alone.

export const CODES = [
  // Entries
  'version',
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
  'unreachable', // a client's, never a host's answer
  'refused',
  // Hosts, taking an entry in
  'canonical',
  'path',
  'time',
  'body',
  'signature',
  'future',
  'older',
  'elsewhere',
  'size',
  'stopped',
  // Hosts, taking a file in
  'unnamed',
  'hash',
] as const

export type Code = (typeof CODES)[number]
