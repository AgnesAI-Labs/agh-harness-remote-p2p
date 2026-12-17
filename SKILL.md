---
name: p2p-protocol-primitives
description: 使用 Remote Harness P2P 协议原语：生成与校验配对密钥、派生房间标识、编解码有序分片、归一信令地址、校验信令帧并签发/验证双向认证标签。
---

# Remote Harness P2P 协议原语

本插件把 WebRTC P2P SDK 中确定性的协议部分搬进 AGH 宿主：配对密钥、房间派生、有序分片、信令校验与认证标签。它**不建立真实连接**，也不保存任何密钥。

## 何时使用

- 需要在本地生成一把两端共用的 `pairKey`，或检查应用已有密钥是否满足强度与编码要求。
- 需要确认两端会派生出同一个房间标识（`roomId`），排查“匹配不上”的问题。
- 需要调试单条消息的分片布局，或验证对端发来的分片帧是否合法。
- 需要校验信令地址、信令帧（offer/answer/ice）或认证标签的计算是否正确。

## 工具一览

| 工具 | 用途 |
| --- | --- |
| `p2p_generate_pair_key` | 生成 32 字节配对密钥（无填充 Base64URL），同时返回派生的房间标识 |
| `p2p_inspect_pair_key` | 校验给定密钥的编码与强度，返回 `roomId` 与字节统计 |
| `p2p_chunk_encode` | 把文本或字节编码为有序分片帧（小消息单帧透传） |
| `p2p_chunk_decode` | 按顺序重组分片帧，返回原文与十六进制预览 |
| `p2p_signal_url` | 把 `host` 归一为实际连接的 WebSocket URL，并校验仅 STUN 的 `iceServers` |
| `p2p_check_signal` | 按当前协商状态校验一帧 offer/answer/ice |
| `p2p_auth_tag` | 用配对密钥签发 HMAC 认证标签，或验证对端标签 |
| `p2p_runtime_probe` | 探测本进程是否具备 `RTCPeerConnection` / `WebSocket` |

## 典型流程

1. `p2p_generate_pair_key` 生成密钥（每对设备一把），通过可信渠道交给两端。
2. 两端 `p2p_inspect_pair_key` 得到相同 `roomId`，确认密钥一致。
3. 用 `p2p_signal_url` 确认信令地址；自托管时两端必须指向同一服务。
4. 协商过程中用 `p2p_check_signal` 核对每帧的顺序与内容。
5. 握手阶段用 `p2p_auth_tag` 先后签发与验证标签，标签一致即证明双方持有同一把密钥。
6. 数据阶段用 `p2p_chunk_encode` / `p2p_chunk_decode` 对齐分片格式。

## 关键约束

- 配对密钥必须是 32 字节密码学随机数：重复周期或等差字节会被判定为弱密钥而拒绝。
- 分片帧头固定 12 字节（`RTCH` 魔数 + messageId + index + total），单帧载荷 8 KiB，单条消息最多 4 MiB，同一时刻最多重组 8 条消息。
- 信令只接受 `wss://`；仅 `localhost`、`127.0.0.1`、`[::1]` 允许明文 `ws://`。地址不能携带用户名、密码、查询串或片段。
- 只接受 STUN 服务，`relay` 候选与含 `typ relay` 的 SDP 一律视为协议违规。
- 传输走直连，不经过 TURN 中继；无法直连时不会回退转发。

## 运行时边界

`p2p_runtime_probe` 会告诉你本进程是否具备 WebRTC 实现。纯 Node.js 宿主默认没有 `RTCPeerConnection`，此时真实 `connect()` 不可用（上游对应错误码 `RTC_UNAVAILABLE`）；需要连接时请在具备 WebRTC 的应用进程中调用上游 SDK，本插件负责的协议原语仍可离线核对。

## 排错

| 现象 | 先行检查 |
| --- | --- |
| `INVALID_PAIR_KEY` | 密钥解码后是否正好 32 字节；Base64URL 是否无填充 |
| `WEAK_PAIR_KEY` | 是否复用了密码、时间戳或短口令派生的字节 |
| `MESSAGE_TOO_LARGE` | 单条消息是否超过 4 MiB，是否应拆成多条 |
| `INVALID_CHUNK_SEQUENCE` | 帧是否按 index 顺序传入，是否混入了另一条消息的帧 |
| `INVALID_SIGNALING_HOST` | 是否用了 `http://` 或带查询串的地址 |
| `INVALID_SIGNAL` | 信令帧顺序、SDP 前缀 `v=0`、relay 候选 |
| 认证失败 | 两端 nonce 顺序、`roomId`、SDP 是否逐字节一致 |

密钥与标签都属于敏感材料：不要写入源码、URL、日志或任务报告。
