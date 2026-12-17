// Unpadded Base64URL helpers shared by the pair-key, room and frame surfaces.
// The wire format is part of the upstream protocol: '+'->'-', '/'->'_', no '='.

export class ProtocolError extends Error {
  constructor(code, message, hint) {
    super(message)
    this.name = 'ProtocolError'
    this.code = code
    this.hint = hint
  }
}

export function toBase64Url(bytes) {
  let binary = ''
  for (const byte of bytes) binary += String.fromCharCode(byte)
  return btoa(binary).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '')
}

export function fromBase64Url(text) {
  if (typeof text !== 'string' || !/^[A-Za-z0-9_-]*$/.test(text)) {
    throw new ProtocolError('INVALID_BASE64URL', 'Expected unpadded Base64URL text.', '只使用 A-Z、a-z、0-9、- 与 _，且不带 = 填充。')
  }
  const padded = text.replaceAll('-', '+').replaceAll('_', '/') + '='.repeat((4 - (text.length % 4)) % 4)
  const binary = atob(padded)
  const bytes = new Uint8Array(binary.length)
  for (let index = 0; index < binary.length; index += 1) bytes[index] = binary.charCodeAt(index)
  return bytes
}

export function toHex(bytes) {
  return Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('')
}

/** Accept a hex string (optionally 0x-prefixed) or unpadded Base64URL text. */
export function parseBytes(input, expectedLength, label) {
  if (input instanceof Uint8Array) {
    if (input.byteLength !== expectedLength) {
      throw new ProtocolError('INVALID_LENGTH', `${label} must be ${expectedLength} bytes.`, `当前长度 ${input.byteLength} 字节，请提供 ${expectedLength} 字节。`)
    }
    return Uint8Array.from(input)
  }
  if (typeof input !== 'string' || input.length === 0) {
    throw new ProtocolError('INVALID_INPUT', `${label} must be text or bytes.`, '提供十六进制或 Base64URL 文本。')
  }
  const hex = input.replace(/^0x/i, '')
  if (/^[0-9a-f]+$/i.test(hex) && hex.length === expectedLength * 2) return fromHex(hex)
  const bytes = fromBase64Url(input)
  if (bytes.byteLength !== expectedLength) {
    throw new ProtocolError('INVALID_LENGTH', `${label} must be ${expectedLength} bytes.`, `当前 ${bytes.byteLength} 字节，请提供 ${expectedLength} 字节的种子或密钥。`)
  }
  return bytes
}

export function fromHex(text) {
  const bytes = new Uint8Array(text.length / 2)
  for (let index = 0; index < bytes.length; index += 1) bytes[index] = Number.parseInt(text.slice(index * 2, index * 2 + 2), 16)
  return bytes
}
