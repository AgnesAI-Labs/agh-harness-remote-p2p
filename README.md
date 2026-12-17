# agh-harness-remote-p2p

AGH 社区插件：把 WebRTC P2P SDK 中确定性的协议部分转换为宿主可调用的只读工具。

- 来源包：`ds-harness-remote-p2p@0.6.12`（MIT），WebRTC 有序二进制 DataChannel SDK。
- 能力：配对密钥生成与校验、房间标识派生、有序分片编解码、信令地址归一、信令帧校验、双向认证标签、运行时能力探测。
- 实现：只依赖 Node.js 内置 Web Crypto 与 `atob` / `btoa`，无第三方依赖，不联网、不读写密钥文件。
- 边界：不建立真实 WebRTC 连接；`connect()` 需要宿主具备 `RTCPeerConnection`，缺失时返回可读错误文本。

## 安装

```sh
agh plugins add ./agh-harness-remote-p2p-0.6.12.tgz --yes
```

## 工具

| 工具 | 说明 |
| --- | --- |
| `p2p_generate_pair_key` | 生成 32 字节配对密钥并给出房间标识 |
| `p2p_inspect_pair_key` | 校验密钥强度、编码并派生房间标识 |
| `p2p_chunk_encode` | 文本/字节 → 有序分片帧 |
| `p2p_chunk_decode` | 分片帧 → 原文 |
| `p2p_signal_url` | 归一信令 WebSocket 地址，校验 STUN 配置 |
| `p2p_check_signal` | 校验一帧 offer/answer/ice |
| `p2p_auth_tag` | 签发或验证 HMAC 认证标签 |
| `p2p_runtime_probe` | 探测 WebRTC / WebSocket 能力 |

另注册技能 `p2p-protocol-primitives` 说明完整流程与排错。

## 开发

```sh
node --test test/*.test.mjs
```

模块导出：`apply` 由 `index.mjs` 的 `main` 提供给宿主；`lib/` 下为可直接单元测试的纯函数。

## 许可

MIT，见 `LICENSE`。
