// HPKE's base mode worked out by hand for the tests (RFC 9180, sections 4 and 5.1), on Node's own
// HMAC, AES-GCM and ChaCha20-Poly1305: the key and nonce a shared secret gives, and the first
// message opened with them. The library uses a package for this; the tests check it against this second reading.

import { createDecipheriv, createHmac } from 'node:crypto'

const ascii = (s: string) => new TextEncoder().encode(s)
const two = (n: number) => Uint8Array.of(n >> 8, n & 0xff)
const join = (...parts: Uint8Array[]) => Uint8Array.from(parts.flatMap((p) => [...p]))

/** The key and base nonce of HPKE's key schedule, base mode: no pre-shared key. */
export function keySchedule(suite: { kem: number; kdf: number; aead: number; hash: 'sha256' | 'sha384' | 'sha512' }, sharedSecret: Uint8Array, info: Uint8Array): { key: Uint8Array; baseNonce: Uint8Array } {
  const suiteId = join(ascii('HPKE'), two(suite.kem), two(suite.kdf), two(suite.aead))
  const extract = (salt: Uint8Array, label: string, ikm: Uint8Array) => new Uint8Array(createHmac(suite.hash, salt).update(join(ascii('HPKE-v1'), suiteId, ascii(label), ikm)).digest())
  // One block of HKDF's expand is enough: a key is 32 bytes, a nonce 12.
  const expand = (prk: Uint8Array, label: string, context: Uint8Array, length: number) =>
    new Uint8Array(createHmac(suite.hash, prk).update(join(two(length), ascii('HPKE-v1'), suiteId, ascii(label), context, Uint8Array.of(1))).digest()).subarray(0, length)
  const none = new Uint8Array(0)
  const context = join(Uint8Array.of(0), extract(none, 'psk_id_hash', none), extract(none, 'info_hash', info))
  const secret = extract(sharedSecret, 'secret', none)
  return { key: expand(secret, 'key', context, 32), baseNonce: expand(secret, 'base_nonce', context, 12) }
}

/** AES-256-GCM, opened with Node's own. `locked` is the locked bytes, then their 16-byte tag. */
export function aesOpen(key: Uint8Array, nonce: Uint8Array, locked: Uint8Array, aad: Uint8Array = new Uint8Array(0)): Uint8Array {
  return aeadOpen('aes-256-gcm', key, nonce, locked, aad)
}

/** ChaCha20-Poly1305, opened with Node's own, the same way. */
export function chachaOpen(key: Uint8Array, nonce: Uint8Array, locked: Uint8Array, aad: Uint8Array = new Uint8Array(0)): Uint8Array {
  return aeadOpen('chacha20-poly1305', key, nonce, locked, aad)
}

function aeadOpen(cipher: 'aes-256-gcm' | 'chacha20-poly1305', key: Uint8Array, nonce: Uint8Array, locked: Uint8Array, aad: Uint8Array): Uint8Array {
  const d = createDecipheriv(cipher as 'aes-256-gcm', key, nonce, { authTagLength: 16 })
  d.setAAD(aad)
  d.setAuthTag(locked.subarray(locked.length - 16))
  return new Uint8Array(Buffer.concat([d.update(locked.subarray(0, locked.length - 16)), d.final()]))
}
