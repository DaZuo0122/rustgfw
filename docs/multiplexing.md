# 多路复用协议与解码流支持

主流代理客户端（Xray、sing-box、mihomo）各自采用不同的复用载体，引擎按实际线缆格式分别提供明文解析器，并在核心层通过 `feed_decoded` / `feed_http3` 统一支持解密后的内层复用流。

## 客户端复用格式对照

| 客户端 | 复用方案 | 线缆格式特点 |
| --- | --- | --- |
| **xray-core** | [Mux.Cool](https://github.com/XTLS/Xray-docs-next/blob/main/docs/en/development/protocols/muxcool.md) / XHTTP `xmux` | Mux.Cool 在单条可靠流中按 `metadata length + optional data length` 封装带子连接 ID 的帧（`New`/`Keep`/`End`）；`xmux` 管理 HTTP/1.1、HTTP/2、HTTP/3 连接复用 |
| **sing-box** | [sing-mux](https://github.com/SagerNet/sing-mux/blob/main/protocol.go) | 支持 `smux`、`yamux`、`h2mux`（默认）。主连接建立后先发送版本与协议选择头，v1 开启 padding 时为每个方向前 16 次写入附加随机填充；`h2mux` 用 HTTP/2 `CONNECT localhost` 打开子流 |
| **mihomo** | `metacubex/sing-mux` | 与 sing-mux 协议头一致，同样支持 `smux`、`yamux`、`h2mux` |

`v1.mux.cool`（Mux.Cool）与 `sp.mux.sing-box.arpa`（sing-mux）均属于代理内部目标标识，在加密隧道外不可见。

## 已实现的复用分析器

- **明文 HTTP/2（h2c）**：解析连接前言、HEADERS/CONTINUATION 帧与 HPACK 压缩块，按 `http2.stream_id` 关联交错的请求与响应。
- **sing-mux（`h2mux` / `smux` / `yamux`）**：读取版本与承载协议选择头，在 v1 开启 padding 时自动剥离双向各前 16 次写入的填充封装。`h2mux` 复用 HTTP/2 解析器并从 `CONNECT localhost` 的 DATA 中提取 SOCKS 格式子流目标；`smux`/`yamux` 按帧头重组子流请求并按 `sing_mux.stream_id` 隔离上下文，单向 FIN 后继续保留目标供反向匹配，双向 FIN 或 RST 后释放状态。
- **Xray Mux.Cool**：按帧长度解析 `New`/`Keep`/`End` 元数据，提取 `mux_cool.session_id`、网络类型、目标地址与端口，在同会话后续响应帧上自动恢复目标上下文。

## 解密流入口

当上述复用载体运行在 TLS、QUIC、VMess 或 VLESS 加密层之内时，纯被动逐包路径仅见外层载体；持有解密流的接入方可直接调用核心解码接口复用全部解析器与规则图：

- `Inspect::feed_decoded`：按 `(FlowScope, stream_id)` 输入已解密的双向有序字节流，复用 HTTP/1、h2c、sing-mux、Mux.Cool、TLS、SOCKS、SSH、VLESS 等全套 TCP 分析器。
- `Inspect::feed_http3`：按 `FlowScope` 维护连接级 QPACK 动态表，按 `http3.stream_id` 解析请求/响应伪头部及普通头部名称（详见[已解密 HTTP/3 流输入](decoded-streams.md)）。
