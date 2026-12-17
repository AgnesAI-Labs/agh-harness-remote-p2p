// WebRTC transport chunking ported from the upstream SDK (chunking module).
// Ordered DataChannel messages are split into small frames and reassembled,
// because some SCTP stacks stall on large single sends.
//
// Frame layout:
//   [0..4)  magic  "RTCH"
//   [4..8)  messageId  uint32
//   [8..10) index      uint16
//   [10..12) total     uint16
//   [12..)  payload    up to RTC_CHUNK_PAYLOAD_BYTES

import { ProtocolError, toHex } from './base64url.mjs'

export const RTC_CHUNK_MAGIC = new Uint8Array([0x52, 0x54, 0x43, 0x48])
export const RTC_CHUNK_HEADER_BYTES = 12
export const RTC_CHUNK_PAYLOAD_BYTES = 8 * 1024
export const RTC_CHUNK_MAX_MESSAGE_BYTES = 4 * 1024 * 1024
const RTC_CHUNK_MAX_TOTAL = Math.ceil(RTC_CHUNK_MAX_MESSAGE_BYTES / RTC_CHUNK_PAYLOAD_BYTES)
const MAX_IN_FLIGHT_MESSAGES = 8
const MAX_ASSEMBLY_AGE_MS = 30_000

function isChunk(frame) {
  if (frame.byteLength < RTC_CHUNK_MAGIC.byteLength) return false
  for (let index = 0; index < RTC_CHUNK_MAGIC.byteLength; index += 1) {
    if (frame[index] !== RTC_CHUNK_MAGIC[index]) return false
  }
  return true
}

export class RtcChunkCodec {
  constructor(framing = 'escaped') {
    if (framing !== 'escaped' && framing !== 'legacy') {
      throw new ProtocolError('INVALID_FRAMING', 'framing must be "escaped" or "legacy".', '默认 escaped；仅兼容旧对端时才用 legacy。')
    }
    this.framing = framing
    this.nextMessageId = 1
    this.assemblies = new Map()
  }

  encode(data) {
    if (!(data instanceof Uint8Array)) {
      throw new ProtocolError('INVALID_INPUT', 'encode expects Uint8Array bytes.', '文本请先用 UTF-8 编码为字节。')
    }
    if (data.byteLength <= RTC_CHUNK_PAYLOAD_BYTES && (this.framing === 'legacy' || !isChunk(data))) return [data]
    if (data.byteLength > RTC_CHUNK_MAX_MESSAGE_BYTES) {
      throw new ProtocolError('MESSAGE_TOO_LARGE', 'WebRTC transport message exceeds the reassembly limit.', '单条消息编码后最多 4 MiB，请自行分块。')
    }
    const messageId = this.nextMessageId
    this.nextMessageId = messageId === 0xffff_ffff ? 1 : messageId + 1
    const total = Math.ceil(data.byteLength / RTC_CHUNK_PAYLOAD_BYTES)
    const frames = []
    for (let index = 0; index < total; index += 1) {
      const start = index * RTC_CHUNK_PAYLOAD_BYTES
      const chunk = data.subarray(start, Math.min(data.byteLength, start + RTC_CHUNK_PAYLOAD_BYTES))
      const frame = new Uint8Array(RTC_CHUNK_HEADER_BYTES + chunk.byteLength)
      frame.set(RTC_CHUNK_MAGIC)
      const view = new DataView(frame.buffer)
      view.setUint32(4, messageId)
      view.setUint16(8, index)
      view.setUint16(10, total)
      frame.set(chunk, RTC_CHUNK_HEADER_BYTES)
      frames.push(frame)
    }
    return frames
  }

  decode(frame) {
    if (!(frame instanceof Uint8Array)) {
      throw new ProtocolError('INVALID_INPUT', 'decode expects Uint8Array bytes.', '按十六进制或 Base64URL 文本提供帧。')
    }
    if (!isChunk(frame)) {
      if (frame.byteLength > RTC_CHUNK_MAX_MESSAGE_BYTES) {
        throw new ProtocolError('MESSAGE_TOO_LARGE', 'WebRTC transport message exceeds the reassembly limit.', '单条消息最多 4 MiB。')
      }
      return frame
    }
    if (frame.byteLength < RTC_CHUNK_HEADER_BYTES) {
      throw new ProtocolError('INVALID_CHUNK_HEADER', 'WebRTC transport chunk header is invalid.', '帧至少 12 字节头部。')
    }
    const view = new DataView(frame.buffer, frame.byteOffset, frame.byteLength)
    const messageId = view.getUint32(4)
    const index = view.getUint16(8)
    const total = view.getUint16(10)
    if (total === 1 && this.framing === 'escaped' && messageId !== 0 && index === 0 && !this.assemblies.has(messageId)) {
      const payload = frame.subarray(RTC_CHUNK_HEADER_BYTES)
      if (payload.byteLength <= RTC_CHUNK_PAYLOAD_BYTES && isChunk(payload)) return payload
    }
    if (messageId === 0 || total < 2 || total > RTC_CHUNK_MAX_TOTAL || index >= total) {
      throw new ProtocolError('INVALID_CHUNK_METADATA', 'WebRTC transport chunk metadata is invalid.', '检查 messageId、index、total 是否符合编码端输出。')
    }
    const chunk = frame.subarray(RTC_CHUNK_HEADER_BYTES)
    if (chunk.byteLength > RTC_CHUNK_PAYLOAD_BYTES
      || (index < total - 1 && chunk.byteLength !== RTC_CHUNK_PAYLOAD_BYTES)
      || (index === total - 1 && chunk.byteLength === 0)) {
      throw new ProtocolError('INVALID_CHUNK_LENGTH', 'WebRTC transport chunk length is invalid.', '除最后一帧外每帧必须满 8 KiB，最后一帧不能为空。')
    }

    this.pruneStale()
    let assembly = this.assemblies.get(messageId)
    if (assembly === undefined) {
      if (index !== 0 || this.assemblies.size >= MAX_IN_FLIGHT_MESSAGES) {
        throw new ProtocolError('INVALID_CHUNK_SEQUENCE', 'WebRTC transport chunk sequence is invalid.', '同一条消息必须从 index 0 开始，且最多 8 条消息并发重组。')
      }
      assembly = { messageId, total, receivedBytes: 0, chunks: [], updatedAt: Date.now() }
      this.assemblies.set(messageId, assembly)
    }
    if (assembly.total !== total || index !== assembly.chunks.length) {
      this.assemblies.delete(messageId)
      throw new ProtocolError('INVALID_CHUNK_SEQUENCE', 'WebRTC transport chunk sequence is invalid.', '帧顺序或 total 与首帧不一致，已丢弃该消息。')
    }
    const receivedBytes = assembly.receivedBytes + chunk.byteLength
    if (receivedBytes > RTC_CHUNK_MAX_MESSAGE_BYTES) {
      this.assemblies.delete(messageId)
      throw new ProtocolError('MESSAGE_TOO_LARGE', 'WebRTC transport message exceeds the reassembly limit.', '重组后超过 4 MiB。')
    }
    assembly.chunks.push(Uint8Array.from(chunk))
    assembly.receivedBytes = receivedBytes
    assembly.updatedAt = Date.now()
    if (assembly.chunks.length < total) return undefined
    this.assemblies.delete(messageId)
    const message = new Uint8Array(assembly.receivedBytes)
    let offset = 0
    for (const part of assembly.chunks) {
      message.set(part, offset)
      offset += part.byteLength
    }
    return message
  }

  reset() {
    this.nextMessageId = 1
    this.assemblies.clear()
  }

  pruneStale() {
    const now = Date.now()
    for (const [messageId, assembly] of this.assemblies) {
      if (now - assembly.updatedAt > MAX_ASSEMBLY_AGE_MS) this.assemblies.delete(messageId)
    }
  }
}

export function describeFrame(frame) {
  const bytes = frame instanceof Uint8Array ? frame : new Uint8Array(frame)
  const chunked = isChunk(bytes) && bytes.byteLength >= RTC_CHUNK_HEADER_BYTES
  if (!chunked) return { chunked: false, byteLength: bytes.byteLength, hex: toHex(bytes.subarray(0, 24)) }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength)
  return {
    chunked: true,
    byteLength: bytes.byteLength,
    messageId: view.getUint32(4),
    index: view.getUint16(8),
    total: view.getUint16(10),
    payloadBytes: bytes.byteLength - RTC_CHUNK_HEADER_BYTES,
  }
}
