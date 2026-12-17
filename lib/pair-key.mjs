// Pairing-key surface ported from the upstream SDK (shared-key module).
// A pair key is 32 cryptographically random bytes shared out-of-band by the app.
// The room identifier is an HMAC over a fixed protocol label, so both ends
// derive the same rendezvous id without ever sending the key to the server.

import { ProtocolError, fromBase64Url, toBase64Url } from './base64url.mjs'

const ROOM_LABEL = 'rtc-channel-core/room/v1'
const PAIR_KEY_BYTES = 32

function predictable(bytes) {
  if (new Set(bytes).size < 16) return true
  const raw = String.fromCharCode(...bytes)
  const encoded = toBase64Url(bytes).slice(0, -1)
  for (const value of [raw, encoded]) {
    for (let period = 1; period <= value.length / 2; period++) {
      if (value.startsWith(value.slice(period))) return true
    }
    let run = 1
    let previous = -1
    for (let i = 1; i < value.length; i++) {
      const delta = (value.charCodeAt(i) - value.charCodeAt(i - 1)) & 255
      run = delta === previous ? run + 1 : 2
      if (run >= 12) return true
      previous = delta
    }
  }
  return false
}

/** Generate a fresh 256-bit pair key as an unpadded Base64URL string. */
export function generatePairKey() {
  const bytes = crypto.getRandomValues(new Uint8Array(PAIR_KEY_BYTES))
  try {
    if (predictable(bytes)) throw new ProtocolError('WEAK_RANDOM', 'Random source produced a weak shared key.', '运行时的 crypto.getRandomValues 不可靠，请更换环境后重试。')
    return toBase64Url(bytes)
  } finally {
    bytes.fill(0)
  }
}

/** Accept a 32-byte Uint8Array, 64-char hex, or unpadded Base64URL string. */
export function readPairKey(secret) {
  const invalid = new ProtocolError(
    'INVALID_PAIR_KEY',
    'Expected pairKey to be 32 bytes, as bytes, hex, or an unpadded Base64URL string.',
    '用 p2p_generate_pair_key 生成，或提供 32 字节密码学随机密钥（Base64URL 为 43 个字符）。',
  )
  let bytes
  if (secret instanceof Uint8Array) {
    bytes = new Uint8Array(secret)
  } else if (typeof secret === 'string') {
    const hex = secret.replace(/^0x/i, '')
    if (/^[0-9a-f]{64}$/i.test(hex)) {
      bytes = new Uint8Array(32)
      for (let index = 0; index < 32; index += 1) bytes[index] = Number.parseInt(hex.slice(index * 2, index * 2 + 2), 16)
    } else {
      try {
        bytes = fromBase64Url(secret)
      } catch {
        throw invalid
      }
    }
  } else {
    throw invalid
  }
  if (bytes.byteLength !== PAIR_KEY_BYTES) throw invalid
  if (predictable(bytes)) {
    bytes.fill(0)
    throw new ProtocolError('WEAK_PAIR_KEY', 'Weak pairKey. Use generatePairKey() or 32 cryptographically random bytes.', '密钥出现重复周期或等差字节，请重新生成。')
  }
  return bytes
}

async function hmacKey(bytes) {
  return crypto.subtle.importKey('raw', bytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify'])
}

/** Derive the RoomId both devices present to the signaling server. */
export async function pairingKey(secret) {
  const bytes = readPairKey(secret)
  try {
    const key = await hmacKey(bytes)
    const roomId = toBase64Url(new Uint8Array(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(ROOM_LABEL))))
    return { key, roomId }
  } finally {
    bytes.fill(0)
  }
}

/** Read-only report: key strength, encoding and derived room identifier. */
export async function inspectPairKey(secret) {
  const bytes = readPairKey(secret)
  const { roomId } = await pairingKey(bytes)
  return {
    byteLength: bytes.byteLength,
    base64url: toBase64Url(bytes),
    roomId,
    distinctBytes: new Set(bytes).size,
    roomLabel: ROOM_LABEL,
  }
}

export { ROOM_LABEL, PAIR_KEY_BYTES }
