// Signaling protocol ported from the upstream SDK (connect / signaling modules).
// Keep wire paths, frame types and the authentication transcript label exactly
// as the public protocol defines them; this surface only validates and helps
// compute values locally, it never opens a socket.

import { ProtocolError, toBase64Url } from './base64url.mjs'

export const DEFAULT_SIGNALING_HOST = 'wss://share.r2049.cn/ws/v1/p2p'
export const SIGNALING_PATH = '/ws/v1/p2p'
export const AUTH_DOMAIN = 'ds-harness-remote-p2p/auth/v1'
const MAX_SDP_BYTES = 32768
const MAX_CANDIDATE_CHARS = 1024

/** Normalize a signaling host into the exact WebSocket URL the SDK dials. */
export function signalingUrl(host = DEFAULT_SIGNALING_HOST) {
  const invalid = new ProtocolError(
    'INVALID_SIGNALING_HOST',
    'Expected a secure signaling host, e.g. wss://signal.example.com.',
    '支持 wss:// 或不带查询参数的 /ws/v1/p2p 地址；仅 localhost / 127.0.0.1 / [::1] 允许明文 ws://。',
  )
  let url
  try {
    url = new URL(host)
  } catch {
    throw invalid
  }
  if (url.username || url.password || url.search || url.hash ||
      (url.pathname !== '/' && url.pathname !== SIGNALING_PATH)) throw invalid
  if (url.protocol === 'https:') url.protocol = 'wss:'
  if (url.protocol === 'http:') url.protocol = 'ws:'
  const local = ['127.0.0.1', '[::1]', 'localhost'].includes(url.hostname)
  if (url.protocol !== 'wss:' && !(local && url.protocol === 'ws:')) throw invalid
  return url.origin + SIGNALING_PATH
}

/** STUN-only ICE server validation: TURN or relay entries are rejected. */
export function stunServers(input) {
  const invalid = () => new ProtocolError('INVALID_SIGNAL', 'Unexpected P2P signaling message.', '信令里的 iceServers 只允许 stun:/stuns:，且不得超过 16 条。')
  if (!Array.isArray(input) || input.length > 16) throw invalid()
  return input.map(server => {
    const urls = Array.isArray(server?.urls) ? server.urls : [server?.urls]
    if (!urls.length || urls.length > 16 || !urls.every(url =>
      typeof url === 'string' && /^stuns?:(?:[a-z0-9.-]+|\[[a-f0-9:]+\])(?::\d{1,5})?$/i.test(url))) throw invalid()
    return { urls }
  })
}

/**
 * Validate one ordered signaling frame against the negotiated session state.
 * Mirrors the upstream rule: ICE may arrive before SDP, a second offer/answer
 * or any relay candidate is a protocol violation.
 */
export function checkSignal(session, frame, outgoing = false) {
  const invalid = () => new ProtocolError('INVALID_SIGNAL', 'Unexpected P2P signaling message.', '按 SDK 的顺序交换 offer/answer/ice，且不接受 relay 候选。')
  if (!session || typeof session !== 'object' || (session.role !== 'initiator' && session.role !== 'responder')) {
    throw new ProtocolError('INVALID_SESSION', 'session.role must be "initiator" or "responder".', '未匹配前不要校验信令帧。')
  }
  if (!frame || typeof frame !== 'object' || typeof frame.type !== 'string') throw invalid()
  if (frame.type === 'ice') {
    const candidate = frame.candidate?.candidate
    if (typeof candidate !== 'string' || candidate.length > MAX_CANDIDATE_CHARS || /\btyp\s+relay\b/i.test(candidate)) throw invalid()
    return { type: 'ice', accepted: true }
  }
  const offer = (session.role === 'initiator') === outgoing
  if (frame.type !== (offer ? 'offer' : 'answer') || session[frame.type] || (!offer && !session.offer) ||
      typeof frame.sdp !== 'string' || !frame.sdp.startsWith('v=0\r\n') || frame.sdp.length > MAX_SDP_BYTES ||
      /\btyp\s+relay\b/i.test(frame.sdp)) throw invalid()
  return { type: frame.type, accepted: true }
}

/** Ordered transcript both ends sign; any field mismatch fails authentication. */
export function authTranscript(fields) {
  const { role, sessionId, localNonce, remoteNonce, offer, answer } = fields ?? {}
  if ((role !== 'initiator' && role !== 'responder') || typeof sessionId !== 'string' || !sessionId ||
      typeof localNonce !== 'string' || typeof remoteNonce !== 'string' || localNonce === remoteNonce ||
      typeof offer !== 'string' || typeof answer !== 'string') {
    throw new ProtocolError('INVALID_TRANSCRIPT', 'auth transcript needs role, sessionId, two distinct nonces, offer and answer.', '双方各自用本地与远端 nonce 构造同一份 transcript。')
  }
  const initiator = role === 'initiator'
  const nonces = initiator ? [localNonce, remoteNonce] : [remoteNonce, localNonce]
  const sender = initiator ? 'initiator' : 'responder'
  return new TextEncoder().encode(JSON.stringify([AUTH_DOMAIN, sender, sessionId, ...nonces, offer, answer]))
}

async function importKey(pairKey) {
  const raw = pairKey instanceof Uint8Array ? pairKey : new TextEncoder().encode(String(pairKey))
  const bytes = new Uint8Array(raw)
  if (bytes.byteLength !== 32) {
    throw new ProtocolError('INVALID_PAIR_KEY', 'pairKey must be 32 raw bytes.', '先确认 Base64URL 解码后正好 32 字节。')
  }
  return crypto.subtle.importKey('raw', bytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify'])
}

/** Sign the local nonce/proof frame, or verify the peer's frame. */
export async function authTag({ pairKey, fields, tag }) {
  const key = await importKey(pairKey)
  const transcript = authTranscript(fields)
  if (tag === undefined || tag === null || tag === '') {
    const signature = new Uint8Array(await crypto.subtle.sign('HMAC', key, transcript))
    return { signed: true, tag: toBase64Url(signature), transcriptBytes: transcript.byteLength }
  }
  const signature = typeof tag === 'string' ? Uint8Array.from(atob(tag.replaceAll('-', '+').replaceAll('_', '/')), c => c.charCodeAt(0)) : new Uint8Array(tag)
  const verified = await crypto.subtle.verify('HMAC', key, signature, transcript)
  return { signed: false, verified, transcriptBytes: transcript.byteLength }
}
