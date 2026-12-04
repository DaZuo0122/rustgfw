# 协议识别覆盖说明

下表梳理了主流协议与代理部署形态下，被动逐包引擎（无代理密钥、无 TLS/QUIC 应用密钥）当前能提取的字段与识别能力。协议清单参考 Xray、sing-box 与 mihomo 的公开支持列表。

| 协议 / 传输形态 | 可提取的外层与协议字段 | 当前状态 |
| --- | --- | --- |
| HTTP/1 代理、`Upgrade`（WebSocket / HTTPUpgrade） | 请求行、Host、authority、CONNECT 目标、状态码、`Upgrade` 提议与 101 协商结果 | 完整解析明文 HTTP/1 及流水线/chunked；加密在 TLS 内时仅见外层 TLS |
| 明文 HTTP/2（h2c）、sing-mux（`h2mux`/`smux`/`yamux`）、Xray Mux.Cool | stream/session ID、伪头部、子流目标网络/地址/端口、padding 剥离 | 完整解析明文载体；外层加密时可通过 `feed_decoded` 接入明文 |
| DNS（UDP/TCP 53）、SSH、SOCKS4/4a/5 | DNS 问题与 A/AAAA/CNAME 答案、SSH 软件标识行、SOCKS 目标与认证类型 | 完整解析，支持跨分段重组与 CIDR 匹配 |
| WireGuard、OpenVPN（TCP/UDP） | WireGuard 报文类型与双向收发索引关联；OpenVPN 双向 hard reset 握手、UDP opcode 与包计数 | 已支持结构与状态关联，端口无关 |
| 裸 VLESS（无 TLS/REALITY/自身加密） | v0 请求头命令（TCP/UDP/Mux/Rvs）、目标地址与端口（不记录 UUID） | 已支持明文结构解析 |
| TLS 封装代理：Trojan、AnyTLS、VLESS/VMess over TLS、REALITY、ShadowTLS、Naive、gRPC/WS/XHTTP over TLS | 1. 明文 TLS ClientHello/ServerHello（SNI、ALPN、版本、套件、扩展、ECH 标记）<br>2. Trojan 长度序列决策树（`trojan.*`）<br>3. `TlsBehavior`：外层握手 RTT、早期中等记录拆分突发、首轮大响应相对延迟、全流滑窗嵌套握手轮次<br>4. `TcpRtt`：ACK 传输 RTT 与跨层拉普拉斯应用 RTT 持续差值/比值 | **AnyTLS**（含可调 padding 与连接复用）和 **Trojan** 可通过 `tls_behavior.*` + `tcp_rtt.*` 组合在广域网、随机丢包与跨洋高 RTT 下稳定检出；外层 TLS 握手本身与正常 HTTPS 一致的场景依赖后握手行为与时序组合 |
| QUIC 封装代理：Hysteria2（plain / Salamander / Gecko）、TUIC v5（TCP 与 `native`/`quic`/`udp_over_stream` UDP-relay） | 1. 标准 v1/v2 Client/Server Initial（SNI、ALPN、传输参数、DATAGRAM 上限、Retry 校验）<br>2. `UdpShape`：前 16 包形态、随机碎片首轮候选（覆盖 Gecko）、短首部与 Initial CID 前缀匹配<br>3. `UdpBehavior`：外层握手 RTT（含 Initial 重传刷新与 PTO 异常回退）、独立 QUIC ACK 与代理数据时间差、突发合并跨层拉普拉斯 RTT、TLS-in-QUIC / QUIC-in-QUIC 滑窗嵌套握手轮次 | **Hysteria2**（plain BBR/Brutal、Salamander、Gecko）与 **TUIC v5**（TCP 代理及交互式 HTTP/3、DNS、RPC UDP-relay）均已覆盖，在 ISP UDP QoS、跨洋 120–200 ms 链路及 QUIC 连接迁移/NAT 重绑定后的纯 1-RTT 新五元组上可独立检出；高频等间隔 VoIP 等周期流存在物理混叠边界 |
| 其他 QUIC 代理：MASQUE、ShadowQUIC、TrustTunnel H3、XHTTP H3 | 同上 QUIC Initial、`UdpShape` 与 `UdpBehavior` 通用外层特征 | 通用外层特征已具备，尚未针对具体实现完成系统抓包校准 |
| 全加密/随机外观流量：Shadowsocks AEAD/2022、VMess 原生加密、VLESS Encryption、Mieru、AmneziaWG | `fet.*` 首包字节统计与豁免条件、`tcp_shape.*` / `udp_shape.*` 包长序列、时间间隔、突发与三元组 | 提供通用统计与包形态候选特征；无密钥时无确定性协议签名 |
| OpenConnect（TLS / DTLS） | TLS 握手与 DTLS 1.2/1.3 明文 ClientHello / HelloVerifyRequest / ServerHello（含分片重组与 cookie 交换） | 已支持外层 TLS/DTLS 载体识别 |

## 分层原则

引擎将规则字段严格分为两层：

1. **协议事实层**：从明文报头或公开握手密钥中确切解析出的结构字段（如 `tls.sni`、`quic.alpn`、`http.host`、`dns.answer_ipv4`）。
2. **外层行为与统计层**：针对加密隧道的包长、突发、方向与跨层时序特征（如 `fet.*`、`trojan.*`、`tcp_rtt.*`、`tls_behavior.*`、`udp_behavior.*`）。这类特征按通用可观测维度暴露，由规则文件自由组合并在目标网络背景流量下校准误报。

## 主动探测说明

当前引擎聚焦纯被动流检查，暂不实现针对 REALITY 或 Shadowsocks 的主动探测。REALITY 对未认证连接会透传至伪装目标站，主动探针需要严格授权的实验环境与直连基线对照，不在当前默认引擎路径内。
