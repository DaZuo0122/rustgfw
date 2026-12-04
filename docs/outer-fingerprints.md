# 外层流量形态与跨层行为分析

当代理运行在 TLS、QUIC 或自定义全加密封装之内时，被动观察者无法读取应用层明文，但外层包长、记录切分、方向交替与跨层 RTT 仍会暴露清晰的结构与时序规律。RustGFW 将这些可观测特征拆分为独立的按需分析器，通过通用数值和布尔字段暴露给规则表达式。

## 研究背景

- **首包随机性启发式**（[IMC 2020](https://gfw.report/publications/imc20/en/)、[USENIX Security 2023](https://gfw.report/publications/usenixsecurity23/en/)）：首包平均置位数、可打印字符比例、熵值及明文前缀可筛除常规明文与标准协议，适合作为全加密流量候选。
- **嵌套 TLS 指纹**（[USENIX Security 2024](https://www.usenix.org/conference/usenixsecurity24/presentation/xue-fingerprinting)）：即使套上外层 TLS，内层 TLS 握手的 ClientHello → ServerHello+Cert → Client Finished 交互在包长、突发和响应节奏上依然可辨。
- **跨层 RTT 差异**（[NDSS 2025](https://www.ndss-symposium.org/wp-content/uploads/2025-966-paper.pdf)）：传输层 ACK 反映客户端到代理的往返（`RTT_cp`），而应用层载荷往返包含代理到远端目标的额外延迟（`RTT_cp + RTT_pt`）。在单跳直连连接中两者基本一致，在代理连接中两者会明显拉开。
- **QUIC 混淆形态**（[Hysteria2 Gecko 规范](https://www.hy2.io/docs/developers/Protocol/#gecko-obfuscation)）：Gecko 将 QUIC 长首部包拆成 2–8 个随机填充数据报并叠加 Salamander 混淆；Salamander 自身则对每个 QUIC 数据报做保长（+8 字节）随机遮盖。

## TCP 外层分析器

### `TcpShape`（重组前早期包形态）

通过 `TcpPacketAnalyzer` 观察前 16 个带载荷 TCP 包，保留原始分包边界并跳过相同序号/长度的重传：

- 首包前 64 字节统计（`first_popcount_milli`、`first_printable_per_mille`、`first_entropy_milli`、`first_random_like`）
- 方向包长序列 `signed_lengths`、同向合并突发 `signed_bursts`、首次反向前包数与字节数
- 基于 SYN / SYN-ACK / ACK（核对 32 位序号回绕）估计的 `handshake_rtt_us`、按 `3 * RTT` 切分的 `timed_bursts`，以及四档长度（1–160、161–600、601–1210、1211+ 字节）连续三元组 `size_trigram`
- 包间微秒间隔 `gaps_us`、`last_gap_us`、`origin_first_span_us`、`first_reply_delay_us`

已解码流（`feed_decoded`）无原始 TCP 包边界，不运行此分析器。

### `TcpRtt`（跨层 RTT 差异）

按需观察前 256 个带载荷 TCP 包：

- **传输层 RTT**（`tcp_rtt.transport_median_us`）：将起始方向数据末序号与反向 ACK 精确配对（排除重传），优先取最近三组出入轮次内的中位数。
- **应用层 RTT**（`tcp_rtt.application_estimate_us`）：在 1–1000 ms 范围按 1 ms 步进对最近三组双向载荷时间序列做拉普拉斯核互相关（尺度取传输 RTT 的 1/4，限 1–20 ms）。
- **持续指标**：当归一相关峰不低于 80 千分比时，累计最多 64 轮的差值与比值中位数，输出 `tcp_rtt.sustained_diff_us` 和 `tcp_rtt.sustained_ratio_milli`，用于平滑单轮抖动。

慢后端处理、并发复用或代理紧邻目标站时会缩小或扰动该指标，实际规则通常将其与 `tls_behavior.*` 联合使用。

### `TlsBehavior`（外层 TLS 记录行为）

在 TCP 重组后直接读取外层 TLS record 边界（不受 TCP 分段影响），从明文握手估计外层下行与往返 RTT（`outer_downstream_rtt_us`、`outer_tls_rtt_us`），随后在前 2048 条应用数据记录内以 O(1) 滑窗持续追踪三组特征：

1. **早期客户端拆分突发**：在前 16 个突发内统计小额突发（`< 14 KiB`）中中等长度记录（110–2000 B）的最大条数（`max_client_burst_medium_records`）和拆分次数（`client_split_bursts`）。常规 TLS 栈通常将小于 16 KiB 的单次应用写合为单条记录，而 AnyTLS 的 `padding_scheme` 会将首段拆分为多条中等记录。
2. **首轮大回应与相对延迟**：统计首条大服务端记录（`>= 512 B`）前的上行量、服务端极短控制帧（`<= 64 B`，`pre_large_server_tiny_records`）以及相对外层握手 RTT 归一化的首轮延迟 `first_large_delay_rtt_milli`。
3. **全流滑窗嵌套握手轮次**：持续检测“中等客户端突发（220–4800 B）→ 证书链量级服务端突发（1150–5200 B，<= 3 条记录）→ 客户端实质回应（>= 64 B，过滤 HTTP/2 `WINDOW_UPDATE` 等极短帧）→ 后续服务端回应”，按外层 RTT 核对节奏并累计 `nested_handshake_turns`（伴随极短控制帧时计入 `control_framed_nested_turns`）。即使代理仅在前 `stop` 包填充、随后复用连接跑多条内层 TLS 会话，停止填充后的内层握手依然会被捕获。

**`--reorder-bytes` 配置提醒**：`TlsBehavior` 会持续挂载在前 2048 条应用记录上，丢包重传时一个 16 KiB TLS 记录及其后续突发容易超出默认的 `16384` 字节乱序上限，触发重组失败而阻断正常连接。启用 `tls_behavior.*` 规则时建议设置 `--reorder-bytes 128k`（`rustgfw check` 也会对此给出提示）。

## UDP / QUIC 外层分析器

### `UdpShape`（早期 16 包形态）

按需观察同一五元组前 16 个数据报，提供：

- 首包长度与前 64 字节统计、双向包长序列、微秒级包间隔。
- QUIC 形态计数：`first_quic_initial_shape`、`quic_zero_rtt_shape_datagrams`、`quic_handshake_shape_datagrams`、`quic_coalesced_long_header_datagrams`。
- 短首部与 CID 关联：`short_header_form_packets`、`short_header_fixed_bit_packets`，以及短首部目的 CID 前缀与反向 Initial 源 CID 的匹配计数 `short_header_initial_cid_matches`（仅在同一五元组内统计）。
- **随机碎片首轮候选**（`fragmented_random_candidate`）：首次反向前至少 2 个同向随机外观包、累计 `>= 1200 B`、包长有变化且非标准 QUIC Initial。对应 Hysteria2 Gecko 的 2–8 片分片格式；规则中建议组合 `udp_shape.origin_first_run <= 8`，避免高频小包高熵 UDP（如 15+ 包首轮 VoIP）误触。
- **等长随机首轮**：Salamander 默认首轮发出两个等长随机包，可用 `origin_first_run == 2 && first_len >= 1200 && first_len <= 1500 && origin_first_random_like_packets >= 1 && origin_first_varied_lengths == false && first_quic_initial_shape == false` 构造候选。

### `UdpBehavior`（握手后跨层行为）

按需观察同一 UDP 五元组前 2048 个数据报，不依赖明文 QUIC 首部，同时适用于标准 QUIC（Hysteria2 plain、TUIC v5）、混淆外层（Salamander、Gecko）以及迁移后的纯 1-RTT 新五元组。

分析器先从首轮双向交换估计外层握手 RTT（`outer_downstream_rtt_us`、`outer_rtt_us`）。为应对弱网与 ISP UDP QoS：
- 等待首个服务端回复期间若收到重传 QUIC Initial（或隔 50 ms 以上的不透明重传包），自动刷新客户端起始时间戳，避免把 PTO 计时算入握手 RTT。
- 若握手丢包仍导致外层 RTT 异常偏高，一旦积累至少 3 个后握手独立 ACK RTT 且握手 RTT 超过其中位数 2–3 倍，内部基准会自动回退至后握手 ACK RTT。
- 标准 QUIC 进入 1-RTT 阶段后自动忽略迟到或重传的外层 Long Header 包。

握手后以有界内存提取三组核心特征：

1. **独立 QUIC ACK 与代理数据时间差**：当客户端发出实质突发（`>= 96 B`，覆盖常规代理与封装后的 DNS/RPC 小包）且在下一个 `>= 60 B` 请求到达前，若服务端先回发独立小 ACK（`<= 95 B`），随后间隔至少 `clamp(effective_down_rtt / 2, 8ms, 20ms)` 才回发实质数据（`>= 115 B`），计入 `ack_before_data_turns` 并更新 `ack_rtt_median_us`、`data_rtt_median_us`、`ack_data_gap_median_us`。
   - 代理端 QUIC 栈会在 `RTT_cp` 内立即（或按 RFC 9000 §13.2.1 delayed ACK 在 +25 ms 内）发送独立 ACK，而真实载荷需等待远端目标往返 `RTT_pt`。
   - 将最小间隔封顶在 `20 ms`，保证在 120–200 ms 跨洋链路上即使 `RTT_pt < RTT_cp / 2` 也能稳定计入。
2. **突发合并跨层拉普拉斯 RTT**：对握手后前 256 个实质方向突发（客户端 `>= 64 B` 以纳入 75–85 B 的 HTTP/3 GET，服务端 `>= 96 B` 以排除独立 ACK；同向在自适应窗口内合并为单条突发起始时间）计算拉普拉斯互相关，输出持续差值 `sustained_rtt_diff_us` 与比值 `sustained_rtt_ratio_milli`。按突发等权合并后，可避免高 RTT 跨洋长连接上多包大响应压过单包响应造成的 `2x RTT` 谐波混叠。
3. **TLS-in-QUIC / QUIC-in-QUIC 滑窗嵌套握手轮次**：跳过 `< 100 B` 的独立 ACK，在长度 10 的突发环窗上持续检测“ClientHello/内层 Initial 量级突发（220–4800 B，允许中间跳过 1 条 `<= 450 B` 的外层 NewSessionTicket/认证应答）→ 证书链量级服务端突发（1220–5800 B，<= 6 包）→ 客户端实质回应（>= 100 B）→ 后续服务端突发”，累计 `nested_handshake_turns`、`slow_nested_handshake_turns` 及 `first_nested_delay_rtt_milli`。

## 规则组合建议与已知边界

实测覆盖常规广域网、ISP UDP QoS（bufferbloat、policer、Gilbert-Elliott 突发丢包）、120–200 ms 跨洋链路、TUIC UDP-relay 以及 QUIC 连接迁移后，建议按场景组合规则：

- **广域网 / QoS 下的 QUIC 代理（TLS-in-QUIC / QUIC-in-QUIC）**：将 `udp_behavior.nested_handshake_turns >= 1` 与时序分离条件组合（`ack_before_data_turns >= 2 && ack_data_gap_median_us >= 15000` 或 `sustained_rtt_diff_us >= 15000 && sustained_rtt_ratio_milli >= 2000`）。严苛 policer 下直连 HTTP/3 大 POST 重传与 GET 响应交错偶尔会在 `1x` RTT 内触发裸 `nested_handshake_turns >= 2`，因此生产规则应附带时序条件。
- **无内层握手的 TUIC / Hysteria2 UDP-relay（DNS / 交互式 RPC）**：使用双时序组合 `udp_behavior.ack_before_data_turns >= 4 && udp_behavior.ack_data_gap_median_us >= 15000 && udp_behavior.sustained_rtt_diff_us >= 12000 && udp_behavior.sustained_rtt_ratio_milli >= 1250`。
- **物理边界**：
  1. 直连 HTTP/3 在同一连接上零停顿连续发送 1.4–2.6 KiB 大 POST 到 60+ ms 慢响应后端并返回 1.4–3.6 KiB 响应时，外层时序与包长形态会与代理复用同构。
  2. 高频等间隔周期 UDP 流（如 25 ms 间隔的 VoIP/游戏帧，发包周期小于 `RTT_pt`）因连续发包覆盖待匹配轮次且周期互相关混叠，无法靠外层时序稳定识别。

## 时间戳来源

`Packet.capture_time` 区分 `kernel`（Linux NFQUEUE `NFQA_TIMESTAMP`）、`receive`（接收线程单调时钟）和 `none`。跨来源、缺失或时间倒退时，依赖时间的间隔字段记为 `?` 且不参与数值比较。

## 已解密流复用

`Inspect::feed_decoded` 与 `Inspect::feed_http3` 供持有应用明文的接入方复用所有内层分析器（HTTP/1、HTTP/2、HTTP/3、TLS、SOCKS、SSH、VLESS、sing-mux、Mux.Cool 等）。原始 NFQUEUE / WinDivert 路径不执行解密，仅分析外层可见协议与行为。
