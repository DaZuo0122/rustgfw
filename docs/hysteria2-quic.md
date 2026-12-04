# Hysteria2、TUIC 与 QUIC 可见性

Hysteria2 建立在标准 QUIC 和 QUIC DATAGRAM 之上，通过 HTTP/3 `POST /auth`（响应 `233`）认证，未认证请求伪装为普通 HTTP/3 站，默认客户端还会模仿 Chrome 的 QUIC 握手参数。TUIC v5 同样基于标准 QUIC，支持自定义或 `h3` ALPN、`0-RTT` 握手以及 `native`（DATAGRAM）/ `quic`（单向流）/ `udp_over_stream` 三种 UDP-relay 模式。单靠端口、ALPN 或 `datagram_max_size` 无法将它们与普通 HTTP/3 区分开，必须结合握手后的跨层行为。

## 各观测层面的能力与边界

| 输入层面 | 可提取的特征 | 适用范围与限制 |
| --- | --- | --- |
| **标准 QUIC v1/v2 Initial** | 解开公开 Initial 保护，提取 SNI、ALPN、TLS 扩展序列、传输参数整数值与 `quic.datagram_max_size` | 适用于标准明文握手筛选；默认 Hysteria2 与 Chrome 握手参数集合高度接近且每次启动随机排序扩展，适合作为辅助条件 |
| **早期 16 包形态（`udp_shape.*`）** | Gecko 首轮 2–8 片随机碎片候选（`fragmented_random_candidate` + `origin_first_run <= 8`）、Salamander 等长随机首轮、短首部与 Initial CID 前缀匹配 | 可在握手阶段提前捕获 Gecko 分片；对标准 QUIC 代理需配合后握手特征 |
| **握手后跨层行为（`udp_behavior.*`）** | 外层握手 RTT（含 Initial 重传刷新与 PTO 异常值回退）、独立 QUIC ACK 与代理数据时间差、突发合并跨层拉普拉斯 RTT、TLS-in-QUIC / QUIC-in-QUIC 滑窗嵌套握手轮次 | 同时覆盖 **Hysteria2**（plain BBR/Brutal、Salamander、Gecko）与 **TUIC v5**（TCP 代理及交互式 HTTP/3、DNS、RPC UDP-relay），也适用于连接迁移后的纯 1-RTT 新五元组。零停顿连续大 POST 到高 TTFB 慢后端的直连 HTTP/3 以及发包周期小于 `RTT_pt` 的高频 VoIP 流属于物理同构/混叠边界 |
| **可信解密适配器（`feed_http3`）** | 直接解析已解密 HTTP/3 请求流与 QPACK 动态表，可用表达式精确匹配 `POST /auth`、`hysteria-auth` 头部名称与 `233` 状态码 | 需要接入方提供解密后的有序 QUIC 流；纯被动 NFQUEUE 路径无 1-RTT 密钥 |

## 组合规则参考

- **通用广域网 QUIC 代理（覆盖 Hysteria2 全模式与 TUIC TCP / HTTP/3 UDP-relay）**：
  ```text
  (udp_behavior.nested_handshake_turns >= 1 && udp_behavior.ack_before_data_turns >= 2 && udp_behavior.ack_data_gap_median_us >= 15000)
  || (udp_behavior.nested_handshake_turns >= 1 && udp_behavior.sustained_rtt_diff_us >= 15000 && udp_behavior.sustained_rtt_ratio_milli >= 2000)
  ```
- **交互式纯 UDP-relay（TUIC / Hysteria2 承载 DNS、RPC 等无内层 TLS/QUIC 负载）**：
  ```text
  udp_behavior.ack_before_data_turns >= 4 && udp_behavior.ack_data_gap_median_us >= 15000 && udp_behavior.sustained_rtt_diff_us >= 12000 && udp_behavior.sustained_rtt_ratio_milli >= 1250
  ```
- **Gecko 首轮分片加速**：
  ```text
  udp_shape.fragmented_random_candidate == true && udp_shape.origin_first_run <= 8
  ```
- **已解密 HTTP/3 认证形状**（配合 `decoded-http3` / `feed_http3`）：
  ```text
  fresh.http3.status == 233 && http3.method == POST && http3.path == /auth && http3.authority == hysteria && http3.request_header_name == hysteria-auth
  ```

## 参考资料

- [Hysteria2 协议规范](https://v2.hysteria.network/docs/developers/Protocol/)、[TUIC v5 规范](https://github.com/tuic-protocol/tuic/blob/master/SPEC.md)
- [RFC 9001（QUIC TLS）](https://www.rfc-editor.org/rfc/rfc9001.html)、[RFC 9221（QUIC DATAGRAM）](https://www.rfc-editor.org/rfc/rfc9221.html)、[RFC 9312（QUIC 可管理性）](https://www.rfc-editor.org/rfc/rfc9312.html)
- [USENIX Security 2025：QUIC SNI 过滤测量](https://gfw.report/publications/usenixsecurity25/data/paper/quic-sni.pdf)、[NDSS 2025：跨层 RTT 指纹](https://www.ndss-symposium.org/wp-content/uploads/2025-966-paper.pdf)、[Brutal 拥塞控制分析](https://ensa.fi/papers/congestion.pdf)
- QUIC 迁移处理详见[连接迁移设计](quic-migration.md)。
