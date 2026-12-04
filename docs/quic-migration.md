# QUIC 连接迁移与规则状态

QUIC 连接与 UDP 五元组解耦：NAT 重绑定或主动迁移会改变客户端地址与端口，端点借助连接 ID（CID）把新路径数据报路由回原连接。由于新 CID 通过加密的 `NEW_CONNECTION_ID` 帧下发且短首部不含 CID 长度字段，被动旁路仅凭包头无法把两个不同五元组可靠绑定到同一条连接，也无法看到加密的 `PATH_CHALLENGE` / `PATH_RESPONSE` 路径验证结果。

[QUICstep](https://arxiv.org/html/2304.01073) 一类方案更是直接把长首部握手走隧道、1-RTT 短首部走直连路径。对直连侧的 NFQUEUE 而言，新五元组从首包起就是纯 1-RTT 短首部，完全没有 QUIC Initial。

## 引擎处理策略

### 1. 逐包路径：严格五元组隔离 + 迁移后独立行为观测

- **状态隔离**：引擎按 `(FlowScope, UDP 五元组)` 独立维护流状态，新五元组一律从全新状态起步，不会仅凭可见 CID 继承旧路径的 `allow`、`block` 或 `quic.*` 握手字段。UDP 阻断由用户态逐包执行，内核卸载不会跨五元组沿用旧判定。
- **迁移后独立检测**：虽然新五元组上没有 `quic.*` Initial 信息，但 `UdpBehavior` 在纯 1-RTT 流量上仍可独立工作。无论是 NAT 端口重绑定、Wi-Fi 到蜂窝的 IP+端口迁移，还是类 QUICstep 的隐藏握手路径，`UdpBehavior` 都会从新路径首轮双向交互重新估计新路径 RTT，并在不跨五元组关联 CID 的前提下继续提取独立 ACK-数据间隔、跨层 RTT 差与嵌套握手轮次。
- **早期辅助形态**：`udp_shape.short_header_form_packets`、`short_header_fixed_bit_packets` 以及同五元组内的 `short_header_initial_cid_matches` 提供短首部形态计数；`quic.disable_active_migration` 和 `quic.active_connection_id_limit` 记录客户端在 Initial 中声明的迁移能力。

### 2. 已解密流路径：连接级 `FlowScope` 延续

对于持有解密流与已认证连接身份的接入方（`Inspect::feed_http3` / `rustgfw decoded-http3`）：

- 迁移后继续沿用同一个连接 `FlowScope` 与 QUIC stream ID，每次输入把 `origin`、`target` 更新为当前路径端点。
- 规则中的 `source`、`destination` 随当前路径变化，请求流的 `origin`、`target` 保留首次输入时的端点（即使 HEADERS 因 QPACK 阻塞而在迁移后才完成解码）。
- HTTP/3 请求上下文、QPACK 动态表和逐流裁决自动延续。

## 后续扩展方向

若未来接入提供已认证连接事件的 QUIC 解码器，可由解码器向核心通告稳定的连接 ID、当前路径与 CID 生命周期，再由平台后端按需同步路径策略。

参考：[RFC 9000 §5.1、§9](https://www.rfc-editor.org/rfc/rfc9000.html)、[RFC 9287](https://www.rfc-editor.org/rfc/rfc9287.html)、[QUICstep](https://arxiv.org/html/2304.01073)。
