# 表达式规则

Linux（`nfqueue`）、Windows（`windivert`）和 `decoded-http3` 命令均通过 `-r <path>`（或 `--rules` / `--rules-file`）加载 JSON 格式的表达式规则文件。每条规则包含唯一的 `id` 与匹配条件 `expr`，可通过 `requires` 引用同文件中的其他规则 ID，将跨包、跨方向或跨子流事件串联成规则链。

可用 `rustgfw check <rules.json>` 离线校验语法、依赖图和启用的分析器，用 `rustgfw fields` 查看全部可用字段。

```json
{
  "expressions": {
    "blocked_web": "http.host == \"blocked.test\" || tls.sni == \"blocked.test\"",
    "blocked_dns": "proto == udp && fresh.dns.qname == \"blocked.test\""
  },
  "rules": [
    {
      "id": "block_web_host",
      "expr": "proto == tcp && @blocked_web",
      "action": "block"
    },
    {
      "id": "drop_one_dns_query",
      "expr": "@blocked_dns",
      "action": "drop_packet"
    },
    {
      "id": "rewrite_udp_payload",
      "expr": "proto == udp && dst.port == 5353 && payload == \"old\"",
      "action": "replace_udp_payload",
      "replacement": "new"
    },
    {
      "id": "drop_correlated_wireguard_data",
      "expr": "proto == udp && fresh.wireguard.type == data && wireguard.receiver_matched == true",
      "action": "drop_packet"
    },
    {
      "id": "drop_openvpn_after_reverse_reset",
      "expr": "proto == udp && openvpn.stage == handshake && openvpn.client_reset == 7 && openvpn.server_reset == 8",
      "action": "drop_packet"
    },
    {
      "id": "block_socks_proxy_target",
      "expr": "proto == tcp && socks.command == connect && socks.target_host == blocked.test",
      "action": "block"
    },
    {
      "id": "drop_quic_initial_by_sni",
      "expr": "proto == udp && fresh.quic.sni == blocked.test",
      "action": "drop_packet"
    }
  ]
}
```

典型运行方式：`rustgfw nfqueue -q 100 --nft forward -r rules.json`。静态传输层规则（`--rule`）始终先于表达式规则执行；暂未提供热重载入口。

## 规则依赖、作用域与优先级

下面示例先记录 UDP 流中的 DNS 查询，等后续响应同时满足条件时再丢弃响应包：

```json
{
  "rules": [
    { "id": "query_seen", "expr": "proto == udp && fresh.dns.qname == blocked.test && dns.qr == query" },
    { "id": "drop_answer", "requires": "query_seen", "expr": "proto == udp && fresh.dns.qname == blocked.test && dns.qr == response", "action": "drop_packet", "priority": 2 }
  ]
}
```

- **依赖图（`requires`）**：支持规则 ID、`&&`、`||` 与括号，例如 `(query_seen || fallback_seen) && server_seen`。依赖按拓扑顺序求值，文件中规则书写顺序任意；加载时校验未知 ID、重名、循环依赖和作用域兼容性。无 `action` 的规则仅作状态标记，历史命中不会自动撤销，因此 `requires` 不支持取反。
- **静态复用（`expressions`）**：可用 `@名称` 在 `expr` 中复用命名表达式，加载时递归展开并检查循环引用。
- **优先级（`priority`）**：范围 1–5，默认 3；同一次裁决若多条带动作规则同时成立，数字较小者生效（同级按文件顺序），其余命中仍保留记录。
- **作用域（`scope`）**：默认 `flow`（随外层连接或 UDP 会话保存）；需要按子流隔离时可设为 `http2.stream_id`、`http3.stream_id`、`sing_mux.stream_id` 或 `mux_cool.session_id`。子流规则仅在当前批次更新对应 ID 时求值，可依赖同子流或外层 `flow` 规则。原始 TCP 路径上的 `block` 仍阻断整条 TCP 连接，已解密 HTTP/3 路径则按请求流返回裁决。

## 表达式语法

- 逻辑运算符：`!`、`&&`、`||` 及括号（优先级依次递减）。
- 字面量：支持裸词与双引号字符串（支持 `\"`、`\\`、`\\n`、`\\r`、`\\t`）。
- 比较运算符：
  - 字符串与载荷：`==`、`!=`、`contains`、`starts_with`、`ends_with`。域名类观察字段忽略 ASCII 大小写；`http.method`、`http.target`、`tls.alpn`、`tls.server_alpn`、`quic.alpn`、`dtls.alpn`、`dtls.server_alpn` 以及载荷区分大小写。
  - 数值（端口、`payload.len` 及十进制数值观察字段）：`==`、`!=`、`<`、`<=`、`>`、`>=`（按无符号整数比较，字段缺失时为假）。
  - IP / CIDR：`==`、`!=`、`in`（支持 IPv4/IPv6 CIDR）。
  - 存在性与当包刷新：`field exists` 检查字段至少有一个值；`fresh.<field>` 要求该字段由当前包或当前批次更新（常用于逐包动作，避免沿用旧值）。
  - `field != value` 等价于 `!(field == value)`，字段缺失时也为真；若要求字段存在且不等于某值，请写 `field exists && field != value`。

## 可用字段一览

### 传输层与原始载荷

| 字段 | 示例 | 说明 |
| --- | --- | --- |
| `proto` | `proto == tcp` / `udp` | 传输层协议 |
| `src.port`、`dst.port`、`origin.port`、`target.port` | `dst.port >= 1024 && dst.port < 65535` | 当前包端口或建流首包端口 |
| `src.ip`、`dst.ip`、`origin.ip`、`target.ip` | `src.ip in 10.0.0.0/8` | 单个 IP 或 CIDR（IPv4/IPv6） |
| `reverse` | `reverse == true` | 当前包是否与建流方向相反 |
| `payload`、`payload_hex`、`payload.len` | `payload_hex starts_with 0x00ff && payload.len >= 32` | 当前传输层载荷文本/十六进制字节及字节数 |

### 应用层协议字段

| 字段 | 示例 | 说明 |
| --- | --- | --- |
| `http.host`、`http.method`、`http.target`、`http.request_version`、`http.status`、`http.response_version` | `http.method == CONNECT && http.target ends_with :443` | 明文 HTTP/1 请求行、Host/authority 与响应状态；支持流水线响应按序恢复请求上下文、定长与 chunked 消息体跳过 |
| `http.upgrade_offer`、`http.upgrade_selected` | `http.upgrade_offer == websocket && fresh.http.upgrade_selected == websocket` | 明文 HTTP/1.1 `Upgrade` 提议及 101 响应选择（需含 `Connection: Upgrade`） |
| `http2.stream_id`、`http2.method`、`http2.path`、`http2.authority`、`http2.status` | `http2.path == /blocked && fresh.http2.status == 404` | 明文 h2c 帧与 HPACK 伪头部，响应按 stream ID 恢复请求字段 |
| `http3.stream_id`、`http3.method`、`http3.path`、`http3.authority`、`http3.status`、`http3.request_header_name`、`http3.response_header_name` | `http3.path == /auth && fresh.http3.status == 233` | 已解密 HTTP/3 请求流字段（配合 `decoded-http3` / `Inspect::feed_http3`，普通头部仅记录名称） |
| `mux_cool.session_id`、`mux_cool.status`、`mux_cool.network`、`mux_cool.host`、`mux_cool.port` | `mux_cool.host == blocked.test && fresh.mux_cool.status == keep` | 明文 Xray Mux.Cool 子连接 ID、帧状态与目标，响应自动恢复 `New` 帧目标 |
| `sing_mux.version`、`sing_mux.protocol`、`sing_mux.padding`、`sing_mux.stream_id`、`sing_mux.frame`、`sing_mux.network`、`sing_mux.host`、`sing_mux.port` | `sing_mux.protocol == h2mux && fresh.sing_mux.host == example.org` | 明文 sing-mux（`h2mux`/`smux`/`yamux`）选择头、padding 剥离与子流目标 |
| `dns.id`、`dns.qr`、`dns.opcode`、`dns.qname`、`dns.qtype`、`dns.rcode`、`dns.answer_ipv4`、`dns.answer_ipv6`、`dns.answer_cname` | `dns.qname == example.test && fresh.dns.answer_ipv4 in 203.0.113.0/24` | 端口 53 的 UDP/TCP DNS 消息字段与 IN 类答案段记录（单问题时报告 `qtype`） |
| `tls.sni`、`tls.alpn`、`tls.supported_version`、`tls.ech_extension`、`tls.server_version`、`tls.server_cipher`、`tls.server_alpn` | `tls.alpn == h2 && fresh.tls.server_version == 0x0304` | TCP TLS ClientHello/ServerHello 可见字段（自动跨 HelloRetryRequest 与兼容 CCS；TLS 1.3 服务端 ALPN 在加密区） |
| `tls.client_legacy_version`、`tls.client_random`、`tls.client_session_id`、`tls.client_session_id_len`、`tls.client_compression_methods`、`tls.client_cipher_suite(s)`、`tls.client_extension(s)`、`tls.client_supported_group(s)`、`tls.client_signature_algorithm(s)`、`tls.client_key_share_group(s)`（含 `_no_grease` 版本） | `tls.client_cipher_suites_no_grease == "0x1301,0x1302"` | ClientHello 原始握手与扩展顺序列表；`_no_grease` 剔除 RFC 8701 GREASE 值。同类后缀同样适用于 `quic.tls_client_*` 与 `dtls.client_*` |
| `quic.version`、`quic.sni`、`quic.alpn`、`quic.tls_supported_version`、`quic.ech_extension`、`quic.transport_parameters`、`quic.datagram_max_size`、`quic.server_version`、`quic.server_cipher`、`quic.retry_integrity_valid` | `fresh.quic.alpn == h3 && quic.datagram_max_size > 0` | 任意 UDP 端口的 QUIC v1/v2 Client/Server Initial 解密字段与 Retry 完整性校验（每方向最多检查 8 包） |
| `quic.transport_parameter_id(s)`（含 `_no_grease`）、`quic.max_idle_timeout_ms`、`quic.max_udp_payload_size`、`quic.initial_max_*`、`quic.ack_delay_exponent`、`quic.max_ack_delay_ms`、`quic.disable_active_migration`、`quic.active_connection_id_limit` | `quic.initial_max_data >= 1000000 && quic.max_idle_timeout_ms <= 30000` | ClientHello 中显式携带的 QUIC 传输参数顺序与整数值 |
| `dtls.sni`、`dtls.alpn`、`dtls.supported_version`、`dtls.ech_extension`、`dtls.client_cookie_present`、`dtls.hello_verify`、`dtls.server_version`、`dtls.server_cipher`、`dtls.server_alpn` | `proto == udp && fresh.dtls.sni == blocked.test` | 任意 UDP 端口的 DTLS 1.2/1.3 epoch 0 明文握手（支持分片重组与 cookie 交换） |
| `ssh.protocol`、`ssh.software`、`ssh.banner` | `fresh.ssh.software contains "OpenSSH"` | 任意 TCP 端口任一方向首次 SSH 标识行（受 `--ssh-banner-bytes` 限制） |
| `socks.version`、`socks.command`、`socks.target_type`、`socks.target_host`、`socks.target_port`、`socks.auth` | `socks.target_host ends_with ".example.com"` | 任意 TCP 端口的 SOCKS4/4a/5 客户端请求（不记录认证口令） |
| `vless.candidate`、`vless.command`、`vless.target_type`、`vless.target_host`、`vless.target_port`、`vless.addons_length` | `proto == tcp && vless.candidate == true && vless.target_host == blocked.test` | 裸 VLESS v0 明文请求头结构解析（不记录 UUID） |
| `wireguard.type`、`wireguard.sender_index`、`wireguard.receiver_index`、`wireguard.receiver_matched`、`wireguard.counter` | `wireguard.receiver_matched == true` | 任意 UDP 端口的 WireGuard 报文形状与最近 6 个反向发送索引关联 |
| `openvpn.stage`、`openvpn.client_reset`、`openvpn.server_reset`、`openvpn.opcode`、`openvpn.tx_packets`、`openvpn.rx_packets` | `openvpn.stage == handshake && openvpn.server_reset == 8` | 任意 TCP/UDP 端口的 OpenVPN 双向 reset 握手及 UDP 数据阶段计数 |

### 外层形态与跨层行为字段

详见[外层流量形态与跨层行为分析](outer-fingerprints.md)：

| 字段 | 示例 | 说明 |
| --- | --- | --- |
| `fet.candidate`、`fet.sample_len`、`fet.average_popcount_milli`、`fet.printable_per_mille`、`fet.first_six_printable`、`fet.longest_printable_run`、`fet.tls_http_prefix` | `proto == tcp && fet.candidate == true && fet.sample_len >= 32` | 首方向 TCP 首次交付数据（最多 8192 B）的 FET 随机性启发式采样 |
| `trojan.candidate`、`trojan.seq1`～`trojan.seq4` | `proto == tcp && trojan.candidate == true && trojan.seq1 >= 200` | 客户端兼容 CCS 后前四段交替方向字节数与移植自 OpenGFW 的长度决策树（[MPL-2.0](licenses/MPL-2.0.txt)） |
| `tcp_shape.*`（首包统计、`signed_lengths`、`signed_bursts`、`handshake_rtt_us`、`timed_bursts`、`size_trigram`、`gaps_us` 等） | `tcp_shape.first_random_like == true && fresh.tcp_shape.packet_count >= 3` | 重组前前 16 个带载荷 TCP 包的原始包形态与握手 RTT 切分突发 |
| `tcp_rtt.transport_median_us`、`application_estimate_us`、`diff_us`、`ratio_milli`、`sustained_diff_us`、`sustained_ratio_milli`、`completed_pairs`、`transport_samples`、`correlation_peak_milli` | `proto == tcp && tcp_rtt.sustained_diff_us >= 15000 && tcp_rtt.sustained_ratio_milli >= 1500` | 前 256 个 TCP 载荷包的 ACK 传输 RTT 与跨层拉普拉斯应用 RTT 持续差值/千分比 |
| `tls_behavior.*`（外层握手 RTT、早期中等记录拆分、首轮大响应相对延迟、`nested_handshake_turns`、`control_framed_nested_turns`、`short_reply_*`） | `proto == tcp && tls_behavior.max_client_burst_medium_records >= 3 && tls_behavior.nested_handshake_turns >= 1` | 重组后前 2048 条外层 TLS 应用记录的 O(1) 滑窗行为特征；启用时建议配合 `--reorder-bytes 128k` |
| `udp_shape.*`（首包统计、`first_quic_initial_shape`、`short_header_*`、`quic_*_datagrams`、`origin_first_*`、`fragmented_random_candidate`、`gaps_us` 等） | `proto == udp && udp_shape.fragmented_random_candidate == true && udp_shape.origin_first_run <= 8` | 前 16 个双向 UDP 数据报的首包随机性、QUIC 包头形态、CID 前缀匹配与 Gecko 碎片候选 |
| `udp_behavior.quic_initial_seen`、`outer_downstream_rtt_us`、`outer_rtt_us`、`ack_rtt_median_us`、`data_rtt_median_us`、`ack_before_data_turns`、`ack_data_gap_median_us`、`sustained_rtt_diff_us`、`sustained_rtt_ratio_milli`、`nested_handshake_turns`、`slow_nested_handshake_turns`、`first_nested_delay_rtt_milli` | `proto == udp && udp_behavior.nested_handshake_turns >= 1 && udp_behavior.ack_before_data_turns >= 2 && udp_behavior.ack_data_gap_median_us >= 15000` | 握手后前 2048 个 UDP 数据报的独立 ACK-数据间隔、突发合并跨层拉普拉斯 RTT 与嵌套握手轮次，覆盖标准 QUIC、混淆外层及迁移后 1-RTT 路径 |

## 动作说明

| 动作 | 行为 |
| --- | --- |
| `allow` | TCP 批次消息上仅放行当前消息（后续 HTTP/h2c/DNS/mux 消息继续检查）；非批次流、UDP 流与 HTTP/3 请求流上结束应用层检查 |
| `allow_flow` | 显式结束整条 TCP 连接或当前 UDP/HTTP/3 流的应用层检查 |
| `block` | 阻断整条 TCP/UDP 流（Linux TCP 支持内核卸载；解码流入口按逻辑流返回阻断） |
| `drop_packet` | UDP 上仅丢弃当前数据报；TCP 上阻断整条流 |
| `replace_udp_payload` | 仅用于 UDP，用 `replacement`（UTF-8）或 `replacement_hex`（十六进制字节）替换当前载荷并重算校验和；TCP 上忽略并继续后续规则 |

UDP 分析器判定报文畸形时直接丢弃当前数据报，本次不运行表达式规则，后续数据报继续检查。
