// Agnes 社区插件：Remote Harness P2P 协议原语。
//
// 上游是一个 TypeScript 的 WebRTC P2P SDK（配对密钥、房间派生、有序分片、
// 信令帧校验、双向认证），依赖浏览器或 @roamhq/wrtc 的 RTCPeerConnection，
// 没有可安装的宿主入口。这里把协议中全部确定性的部分转换为只读工具：
//   - p2p_generate_pair_key ：生成 32 字节配对密钥；
//   - p2p_inspect_pair_key  ：校验密钥强度并派生房间标识；
//   - p2p_chunk_encode      ：把一条消息编码为有序分片帧；
//   - p2p_chunk_decode      ：按顺序重组帧并返回原文；
//   - p2p_signal_url        ：把信令地址归一为实际连接的 WebSocket URL；
//   - p2p_check_signal      ：按当前协商状态校验一帧 offer/answer/ice；
//   - p2p_auth_tag          ：签发或验证双向认证标签；
//   - p2p_runtime_probe     ：探测运行时是否具备 WebRTC/WebSocket 能力。
// 不建立真实连接，也不读写密钥文件；不可用的能力返回可读错误文本。

import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { ProtocolError, fromBase64Url, toBase64Url, toHex } from './lib/base64url.mjs'
import { PAIR_KEY_BYTES, ROOM_LABEL, generatePairKey, inspectPairKey, readPairKey } from './lib/pair-key.mjs'
import {
  RTC_CHUNK_HEADER_BYTES,
  RTC_CHUNK_MAX_MESSAGE_BYTES,
  RTC_CHUNK_PAYLOAD_BYTES,
  RtcChunkCodec,
  describeFrame,
} from './lib/chunking.mjs'
import {
  DEFAULT_SIGNALING_HOST,
  SIGNALING_PATH,
  authTag,
  checkSignal,
  signalingUrl,
  stunServers,
} from './lib/signaling.mjs'

const Kind = Symbol.for('TypeBox.Kind')
const TypeBoxOptional = Symbol.for('TypeBox.Optional')
const baseDir = dirname(fileURLToPath(import.meta.url))
const encoder = new TextEncoder()
const decoder = new TextDecoder()

function ok(body) {
  return { content: [{ type: 'text', text: body }] }
}

function failed(code, message, hint) {
  return { content: [{ type: 'text', text: `调用失败（${code}）：${message}\n下一步：${hint}` }], isError: true }
}

function handle(error) {
  if (error instanceof ProtocolError) return failed(error.code, error.message, error.hint)
  if (error instanceof RangeError || error instanceof TypeError) {
    return failed('INVALID_INPUT', error.message, '检查入参类型与长度后重试。')
  }
  const message = error instanceof Error ? error.message : String(error)
  return failed('P2P_ERROR', message, '确认入参来自上游 SDK 的同一协议版本。')
}

function textBytes(value, { allowBase64 = false } = {}) {
  if (value instanceof Uint8Array) return Uint8Array.from(value)
  if (typeof value !== 'string' || value.length === 0) {
    throw new ProtocolError('INVALID_INPUT', 'Expected non-empty text or bytes.', '提供 text 或 Base64URL 编码的 data。')
  }
  if (allowBase64) return fromBase64Url(value)
  return encoder.encode(value)
}

function decodeText(bytes) {
  try {
    const value = decoder.decode(bytes)
    return /[\u0000-\u0008\u000e-\u001f]/.test(value) ? null : value
  } catch {
    return null
  }
}

const meta = {
  isReadOnly: true,
  isDestructive: false,
  isConcurrencySafe: true,
  isOpenWorld: false,
}

const generatePairKeyParameters = {
  [Kind]: 'Object',
  type: 'object',
  properties: {},
  required: [],
  additionalProperties: false,
}

const inspectPairKeyParameters = {
  [Kind]: 'Object',
  type: 'object',
  properties: {
    pairKey: { [Kind]: 'String', type: 'string', minLength: 1, description: '32 字节配对密钥：无填充 Base64URL、64 位十六进制或原始字节文本。' },
  },
  required: ['pairKey'],
  additionalProperties: false,
}

const chunkEncodeParameters = {
  [Kind]: 'Object',
  type: 'object',
  properties: {
    text: { [Kind]: 'String', type: 'string', description: '要编码的 UTF-8 文本（与 data 二选一）。' },
    data: { [Kind]: 'String', type: 'string', description: '要编码的原始字节，无填充 Base64URL。' },
    framing: { [Kind]: 'String', [TypeBoxOptional]: 'Optional', type: 'string', enum: ['escaped', 'legacy'], default: 'escaped' },
  },
  required: [],
  additionalProperties: false,
}

const chunkDecodeParameters = {
  [Kind]: 'Object',
  type: 'object',
  properties: {
    frames: {
      [Kind]: 'Array',
      type: 'array',
      minItems: 1,
      maxItems: 520,
      items: { [Kind]: 'String', type: 'string', description: '一帧的无填充 Base64URL 文本。' },
    },
    framing: { [Kind]: 'String', [TypeBoxOptional]: 'Optional', type: 'string', enum: ['escaped', 'legacy'], default: 'escaped' },
  },
  required: ['frames'],
  additionalProperties: false,
}

const signalUrlParameters = {
  [Kind]: 'Object',
  type: 'object',
  properties: {
    host: { [Kind]: 'String', [TypeBoxOptional]: 'Optional', type: 'string', default: DEFAULT_SIGNALING_HOST, description: '信令服务地址，默认共享服务。' },
    iceServers: {
      [Kind]: 'Array',
      [TypeBoxOptional]: 'Optional',
      type: 'array',
      description: '信令下发的 iceServers（仅 stun/stuns）。',
      items: { [Kind]: 'Object', type: 'object', properties: {} },
    },
  },
  required: [],
  additionalProperties: false,
}

const checkSignalParameters = {
  [Kind]: 'Object',
  type: 'object',
  properties: {
    role: { [Kind]: 'String', type: 'string', enum: ['initiator', 'responder'] },
    sessionId: { [Kind]: 'String', [TypeBoxOptional]: 'Optional', type: 'string' },
    offer: { [Kind]: 'String', [TypeBoxOptional]: 'Optional', type: 'string' },
    answer: { [Kind]: 'String', [TypeBoxOptional]: 'Optional', type: 'string' },
    outgoing: { [Kind]: 'Boolean', [TypeBoxOptional]: 'Optional', type: 'boolean', default: false },
    frame: { [Kind]: 'Object', type: 'object', properties: {} },
  },
  required: ['role', 'frame'],
  additionalProperties: false,
}

const authTagParameters = {
  [Kind]: 'Object',
  type: 'object',
  properties: {
    pairKey: { [Kind]: 'String', type: 'string', minLength: 1, description: '32 字节配对密钥。' },
    role: { [Kind]: 'String', type: 'string', enum: ['initiator', 'responder'] },
    sessionId: { [Kind]: 'String', type: 'string' },
    localNonce: { [Kind]: 'String', type: 'string' },
    remoteNonce: { [Kind]: 'String', type: 'string' },
    offer: { [Kind]: 'String', type: 'string' },
    answer: { [Kind]: 'String', type: 'string' },
    tag: { [Kind]: 'String', [TypeBoxOptional]: 'Optional', type: 'string', description: '省略时签发标签，提供时验证对端标签。' },
  },
  required: ['pairKey', 'role', 'sessionId', 'localNonce', 'remoteNonce', 'offer', 'answer'],
  additionalProperties: false,
}

const runtimeProbeParameters = {
  [Kind]: 'Object',
  type: 'object',
  properties: {},
  required: [],
  additionalProperties: false,
}

const tools = [
  {
    name: 'p2p_generate_pair_key',
    description: '生成一把新的 32 字节配对密钥（无填充 Base64URL），用于两端同一 pairKey 的 P2P 配对。',
    parameters: generatePairKeyParameters,
    meta,
    async execute() {
      try {
        const pairKey = generatePairKey()
        const { roomId } = await inspectPairKey(pairKey)
        return ok([
          `pairKey: ${pairKey}`,
          `roomId: ${roomId}`,
          `bytes: ${PAIR_KEY_BYTES}`,
          `roomLabel: ${ROOM_LABEL}`,
          '提示：通过应用已有的可信渠道把同一把 pairKey 交给两端，不要放进源码、URL 或日志。',
        ].join('\n'))
      } catch (error) {
        return handle(error)
      }
    },
  },
  {
    name: 'p2p_inspect_pair_key',
    description: '校验给定配对密钥的编码与强度，并派生两端共用的房间标识（不联网、不回显无关信息）。',
    parameters: inspectPairKeyParameters,
    meta,
    async execute(args) {
      try {
        const report = await inspectPairKey(args?.pairKey)
        return ok([
          `byteLength: ${report.byteLength}`,
          `distinctBytes: ${report.distinctBytes}`,
          `base64url: ${report.base64url}`,
          `roomId: ${report.roomId}`,
          `roomLabel: ${report.roomLabel}`,
        ].join('\n'))
      } catch (error) {
        return handle(error)
      }
    },
  },
  {
    name: 'p2p_chunk_encode',
    description: '把一条消息编码为 WebRTC 有序分片帧：小消息单帧透传，大消息按 8 KiB 切片并带 RTCH 头。',
    parameters: chunkEncodeParameters,
    meta,
    async execute(args) {
      try {
        const source = args?.data ? fromBase64Url(args.data) : textBytes(args?.text)
        const codec = new RtcChunkCodec(args?.framing ?? 'escaped')
        const frames = codec.encode(source)
        const lines = [
          `messageBytes: ${source.byteLength}`,
          `frameCount: ${frames.length}`,
          `payloadBytes: ${RTC_CHUNK_PAYLOAD_BYTES}`,
          `maxMessageBytes: ${RTC_CHUNK_MAX_MESSAGE_BYTES}`,
          'frames:',
          ...frames.map((frame, index) => {
            const described = describeFrame(frame)
            const suffix = described.chunked
              ? `messageId=${described.messageId} index=${described.index} total=${described.total} payloadBytes=${described.payloadBytes}`
              : `raw payloadBytes=${described.byteLength}`
            return `  [${index}] ${toBase64Url(frame)} (${suffix})`
          }),
        ]
        return ok(lines.join('\n'))
      } catch (error) {
        return handle(error)
      }
    },
  },
  {
    name: 'p2p_chunk_decode',
    description: '按顺序重组 p2p_chunk_encode 产出的分片帧，返回原文与本机可读的字节视图。',
    parameters: chunkDecodeParameters,
    meta,
    async execute(args) {
      try {
        if (!Array.isArray(args?.frames) || args.frames.length === 0) {
          throw new ProtocolError('INVALID_INPUT', 'frames must be a non-empty array.', '把编码得到的帧按顺序传入。')
        }
        const codec = new RtcChunkCodec(args?.framing ?? 'escaped')
        let message
        let received = 0
        for (const frame of args.frames) {
          const decoded = codec.decode(textBytes(frame, { allowBase64: true }))
          received += 1
          if (decoded !== undefined) {
            message = decoded
            break
          }
        }
        if (message === undefined) {
          return ok(`framesConsumed: ${received}\ncompleted: false\n提示：还缺后续分片，补齐后再调用一次。`)
        }
        const asText = decodeText(message)
        return ok([
          `framesConsumed: ${received}`,
          `completed: true`,
          `messageBytes: ${message.byteLength}`,
          `headerBytes: ${RTC_CHUNK_HEADER_BYTES}`,
          `hex: ${toHex(message.subarray(0, 64))}${message.byteLength > 64 ? '…' : ''}`,
          `text: ${asText === null ? '(二进制，不适合直接作为文本显示)' : asText}`,
        ].join('\n'))
      } catch (error) {
        return handle(error)
      }
    },
  },
  {
    name: 'p2p_signal_url',
    description: '把信令服务地址归一为 SDK 实际连接的 WebSocket URL，并校验（仅 STUN 的）iceServers 配置。',
    parameters: signalUrlParameters,
    meta,
    async execute(args) {
      try {
        const url = signalingUrl(args?.host ?? DEFAULT_SIGNALING_HOST)
        const lines = [`url: ${url}`, `path: ${SIGNALING_PATH}`]
        if (args?.iceServers !== undefined) {
          const servers = stunServers(args.iceServers)
          lines.push(`iceServers: ${servers.length}`)
          for (const server of servers) lines.push(`  urls: ${[].concat(server.urls).join(', ')}`)
        } else {
          lines.push('iceServers: (未提供，沿用信令下发的配置)')
        }
        return ok(lines.join('\n'))
      } catch (error) {
        return handle(error)
      }
    },
  },
  {
    name: 'p2p_check_signal',
    description: '按当前协商状态校验一帧 offer/answer/ice：检查回合、SDP 前缀、长度与 relay 候选拒绝规则。',
    parameters: checkSignalParameters,
    meta,
    async execute(args) {
      try {
        const session = {
          role: args?.role,
          sessionId: args?.sessionId ?? 'session',
          ...(typeof args?.offer === 'string' ? { offer: args.offer } : {}),
          ...(typeof args?.answer === 'string' ? { answer: args.answer } : {}),
        }
        const result = checkSignal(session, args?.frame, Boolean(args?.outgoing))
        return ok([`accepted: true`, `type: ${result.type}`, `outgoing: ${Boolean(args?.outgoing)}`].join('\n'))
      } catch (error) {
        return handle(error)
      }
    },
  },
  {
    name: 'p2p_auth_tag',
    description: '按双方 nonce 与 SDP 组装的 transcript，用配对密钥签发 HMAC 认证标签，或验证对端标签。',
    parameters: authTagParameters,
    meta,
    async execute(args) {
      try {
        const pairKey = readPairKey(args?.pairKey)
        const result = await authTag({
          pairKey,
          fields: {
            role: args?.role,
            sessionId: args?.sessionId,
            localNonce: args?.localNonce,
            remoteNonce: args?.remoteNonce,
            offer: args?.offer,
            answer: args?.answer,
          },
          tag: args?.tag,
        })
        if (result.signed) {
          return ok([`signed: true`, `tag: ${result.tag}`, `transcriptBytes: ${result.transcriptBytes}`].join('\n'))
        }
        return ok([`signed: false`, `verified: ${result.verified}`, `transcriptBytes: ${result.transcriptBytes}`].join('\n'))
      } catch (error) {
        return handle(error)
      }
    },
  },
  {
    name: 'p2p_runtime_probe',
    description: '探测当前运行时是否具备 WebRTC 与 WebSocket 能力，说明哪些 P2P 步骤可以在本机直接跑。',
    parameters: runtimeProbeParameters,
    meta,
    async execute() {
      const hasPeerConnection = typeof globalThis.RTCPeerConnection === 'function'
      const hasWebSocket = typeof globalThis.WebSocket === 'function'
      const hasSubtle = Boolean(globalThis.crypto?.subtle)
      const lines = [
        `node: ${process.version}`,
        `webcrypto.subtle: ${hasSubtle}`,
        `RTCPeerConnection: ${hasPeerConnection}`,
        `WebSocket: ${hasWebSocket}`,
        `signalingDefault: ${DEFAULT_SIGNALING_HOST}`,
        hasPeerConnection
          ? 'dataChannel: 可用，浏览器或注入了 WebRTC 实现的运行时可建立真实连接。'
          : 'dataChannel: 不可用。本进程没有 RTCPeerConnection，connect() 会返回 RTC_UNAVAILABLE。',
        hasWebSocket ? 'signaling: 可用，能直连 wss 信令服务。' : 'signaling: 不可用，缺少 WebSocket 全局对象。',
      ]
      return ok(lines.join('\n'))
    },
  },
]

export const main = {
  name: 'agh-harness-remote-p2p',
  apply(ctx) {
    for (const tool of tools) ctx.tools.register(tool)
    const body = readFileSync(join(baseDir, 'SKILL.md'), 'utf8')
    ctx.skills.register({
      name: 'p2p-protocol-primitives',
      description: '使用 Remote Harness P2P 协议原语：配对密钥、房间标识、有序分片、信令帧校验与认证标签。',
      body,
    })
  },
}

export default main
