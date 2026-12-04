# 架构设计

RustGFW 是一个面向 Linux NFQUEUE、Windows WinDivert 以及已解密流接入的数据包与协议检查引擎。当前以 Linux 路径为主要开发与验证环境，Windows 后端可编译并通过模拟/单元测试，真实驱动与 WFP 线上流量验证仍在进行中。

协议识别现状见[协议覆盖说明](protocol-coverage.md)，表达式规则语法见[表达式规则](rules.md)。

## Crate 划分

- **`rustgfw-core`**：平台无关的包解析、TCP 重组、协议分析器、跨层行为分析器、规则图引擎以及 `Inspect` / `Engine` 接口。所有后端通过 `FlowScope` 隔离不同流量域，核心本身不依赖 conntrack ID 或 WinDivert 地址等平台元数据。
- **`rustgfw-linux`**：基于纯 Rust `nfq` netlink 实现的 NFQUEUE 收发循环与 `nftables` 内核策略管理（本地补丁补充了 conntrack zone 解析，无 C/C++ 依赖）。
- **`rustgfw-windows`**：基于 WinDivert 2.2 DLL 的网络层/转发层抓包与重注入，本机模式接入 WFP 静态与动态流阻断，转发模式通过高优先级 WinDivert DROP 句柄执行静态前缀丢弃。细节见 [Windows 后端](windows-backend.md)。
- **根二进制 `rustgfw`**：基于 `clap` 的平台感知 CLI——Linux 提供 `nfqueue`（`nfq`），Windows 提供 `windivert`（`wd`），跨平台共享 `decoded-http3`（`h3`）、`check` 和 `fields` 子命令。

## 包处理与卸载路径

### 核心管线

每个数据包先经过有序静态传输层规则（`core::rules::Rules`），再进入应用层检查器（`core::inspect::Inspect`）：

1. **TCP 重组与多类分析器**：`core::tcp` 负责连续字节交付、乱序缓存、重复裁剪与序号回绕，出现数据冲突重叠或超出每方向乱序预算（默认 16 KiB，`--reorder-bytes` 可调）时直接阻断该流。引擎同时支持三类 TCP 分析器：
   - **单向流分析器**（`AnalyzerRule`）：TLS ClientHello/ServerHello、DNS over TCP、SSH Banner。
   - **双向流分析器**（`BidirectionalAnalyzerRule`）：HTTP/1（含流水线、chunked、`Upgrade`）、明文 HTTP/2（h2c）、sing-mux（`h2mux`/`smux`/`yamux`）、Xray Mux.Cool、SOCKS4/4a/5、明文 VLESS、OpenVPN TCP、FET、Trojan 长度序列、外层 `TlsBehavior`。
   - **重组前原始包分析器**（`TcpPacketRule`）：`TcpShape`、`TcpRtt`，保留真实包边界与内核时间戳。
2. **UDP 分析器**：
   - **单数据报分析器**（`DatagramRule`）：端口 53 DNS 快速路径。
   - **双向 UDP 流分析器**（`UdpStreamRule`）：表达式 DNS、WireGuard、OpenVPN UDP、QUIC v1/v2 Client/Server Initial（含 Retry 完整性校验）、DTLS 1.2/1.3、`UdpShape`、`UdpBehavior`。
3. **按需启用与保守准入**：所有分析器均按规则引用惰性挂载；引擎在新建检查流前会判断当前或后续反向包是否可能命中规则，无关流量直接放行，不占用检查流表。
4. **动作与载荷修改**：表达式规则支持 `allow`、`allow_flow`、`block`、`drop_packet` 和 `replace_udp_payload`。`Policy::decide` 可返回重写后的完整 IP 包（核心自动重算 IP/UDP 长度与校验和），由 NFQUEUE 或 WinDivert 重注入。

### Linux NFQUEUE 与内核卸载

典型启动命令：

```bash
rustgfw nfqueue -q 100 --nft forward -r rules.json --reorder-bytes 128k
```

- **收发解耦**：独立接收线程持续从 netlink socket 读包并投递到容量 4096 的用户态通道；策略线程通过复制描述符提交 verdict，避免处理规则或调用 `nft` 时阻塞收包。队列溢出触发 `ENOBUFS` 时限频告警并继续运行。
- **静态卸载**：开启 `--nft input|output|forward` 后，进程先绑定队列再原子安装独占 `inet` 表，将有序传输规则编译进 `nftables`，退出时收到 `SIGINT`/`SIGTERM` 自动撤销。
- **动态 TCP 卸载**：
  - 默认使用 `(ct zone, ct id)` 超时集合（120 秒过期，115 秒续期），由后台工作线程批量写入，独立线程订阅 conntrack 销毁事件清理状态。发生 `ENOBUFS` 或 `NLMSG_OVERRUN` 时自动清空内核集合并回退到用户态逐包阻断。
  - 指定 `--ctmark 0x80000000`（单 bit 掩码，需配合 `--nft`）可改用 conntrack mark 动态阻断，省去逐流 `nft` 调用与 conntrack ID 碰撞风险。
  - 被阻断流的初始 SYN 会回到用户态重检，防止连接元数据复用误伤新连接；RST 会清除内核条目并放行。
  - UDP 阻断保持在用户态逐包执行。
  - 详细契约见[内核策略与卸载](kernel-policy.md)。

### 已解密流接入

对持有应用层明文的代理或解密适配器，核心提供两个直接入口，跳过包解析与内核策略，复用同一套分析器与表达式规则：

- `Inspect::feed_decoded`：按 `(FlowScope, stream_id)` 接收已解密的双向有序 TCP/子流字节。
- `Inspect::feed_http3`：按 `FlowScope` 维护连接级 QPACK 动态表，按 QUIC stream ID 关联 HTTP/3 请求与响应；CLI 的 `rustgfw decoded-http3 -r rules.json` 直接暴露该入口，详见[已解密 HTTP/3 流输入](decoded-streams.md)。

### 策略热替换边界

`Engine::replace_policy` 支持在两次包处理间替换用户态策略并重置流缓存，但内核静态规则与已卸载连接（尤其是单 bit `--ctmark`）需要按后端语义单独编排清理。CLI 暂未提供热重载入口。

## 资源预算与默认值

Linux 与 Windows 子命令共用同一组资源参数，字节类参数均支持 `k`/`m`/`g` 后缀（如 `--reorder-bytes 128k`）：

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `--inspect-flows` | `16384` | TCP 与有状态 UDP 共用的检查流表上限 |
| `--transport-flows` | `65536` | 静态传输层规则缓存上限 |
| `--flow-idle` | `120` 秒 | 传输层缓存与检查流表的空闲过期时间 |
| `--reorder-bytes` | `16384` | 每方向 TCP 乱序重组字节上限（启用 `tls_behavior.*` 建议 `128k`） |
| `--http-header-bytes` | `16384` | 单条 HTTP/1 请求或响应头部的最大缓冲字节 |
| `--tls-buffer-bytes` | `131072` | TLS 握手消息最大暂存字节 |
| `--dns-message-bytes` | `65535` | 单条 TCP DNS 消息最大缓冲字节 |
| `--ssh-banner-bytes` | `1024` | 单方向 SSH 标识行最大读取字节 |

IPv6 扩展头会按链跳过；原子分片正常解析，其他 IP 分片默认丢弃（Linux 部署时应先经 conntrack 重组再入队）。非 TCP/UDP 流量直接套用默认裁决。

## 后续演进方向

1. Linux 长期高并发压测与容错打磨：持续观测队列拥塞丢包、方向性 conntrack zone 边界以及无中断配置热更新。
2. Windows 真实 WinDivert 驱动与 WFP 静态/动态规则实测，完善转发层动态卸载方案。
3. 扩展外层行为特征覆盖范围，如更多 QUIC 代理变体（MASQUE、ShadowQUIC）及多跳链式代理场景。

> 参考实现：接口设计参考了只读本地参考仓库 `references/opengfw` 与 `references/gfw-rs`；Trojan 长度决策树移植自 OpenGFW，许可见 [MPL-2.0](licenses/MPL-2.0.txt)。
