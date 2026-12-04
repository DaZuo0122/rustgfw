# Windows 后端

Windows 平台提供 `windivert`（别名 `wd`）子命令，复用与 Linux 完全一致的传输层规则、协议分析器与表达式引擎：

```powershell
rustgfw windivert --dll WinDivert.dll --layer network --policy accept -r rules.json
```

- `--layer network`（默认）：捕获本机收发流量。
- `--layer forward`：捕获经本机转发的流量。

## 抓包与重注入机制

- 基于 WinDivert 2.2 DLL 实现收包、裁决与原包重注入，完整保留 80 字节 `WINDIVERT_ADDRESS`（方向、接口索引与校验和标志）。丢弃包时跳过 `Send`。
- 默认放行策略（`--policy accept`）下，抓包过滤器为 `(not icmp and not icmpv6) or fragment`，让正常 ICMP/ICMPv6 走原生路径以避免 WinDivert 重注入部分入站 ICMP 包失败；分片仍进入引擎统一处理。默认丢弃时捕获全部协议。
- 用户态流表目前按双向五元组隔离，以保留双向接口编号不一致时的跨包状态。

## 静态与动态卸载

### 静态前缀卸载

- **本机模式（`network`）**：将有序传输规则开头连续的 `drop` 前缀（遇到首条 `accept` 停止）编译为 WFP 过滤器，在单个事务内提交到 IPv4/IPv6 的 `ALE_AUTH_CONNECT` 与 `ALE_AUTH_RECV_ACCEPT` 层，随会话结束自动撤销。WFP 初始化失败时自动回退到 WinDivert 逐包执行。
- **转发模式（`forward`）**：由于 WFP `IPFORWARD` 层无 TCP/UDP 端口匹配且转发流无本机 ALE 身份，静态 `drop` 前缀由优先级 1 的 WinDivert `DROP` 句柄执行，优先级 0 的普通句柄继续处理其余流量。

### 本机动态流阻断（WFP + WinDivert FLOW）

在 `network` 模式下，只要配置了 `--http-host`、`--tls-sni`、`--dns-name` 或包含可能产生 `DropFlow` 的表达式规则（TCP/UDP `block` 或 TCP `drop_packet`），后端会在打开网络包句柄前先启动 WinDivert FLOW 监听（`flow::FlowEvents`）：

- FLOW 事件提供连接的端点 ID、双端地址、协议与 PID。收到 `DropFlow` 后，后台线程仅对存在唯一端点 ID 的五元组安装 WFP 阻断规则，通过系统单播地址表查询本机 IP 对应的接口 LUID 限定作用域（匹配多个接口或未找到时留在 WinDivert 用户态阻断）。
- 动态规则附加 `IS_REAUTHORIZE` 标志，仅拦截已有连接的重新授权而不影响新连接首次建连；每条规则 5 分钟后自动过期（每 30 秒巡检），端点删除或出现重叠端点时立即撤销，防止 FLOW 删除事件丢失导致规则永久残留。撤销后若连接仍活跃，由 WinDivert 继续逐包阻断。

## 当前验证范围

Windows 侧编译、WinDivert 重注入与 `DropFlow` 交接模拟、FLOW 端点生命周期、规则过期、WFP 条件构造与接口 LUID 查询均已通过单元测试。实际部署需要配套签名的 WinDivert 2.2 DLL/驱动并以管理员权限运行，真实驱动收发与 WFP 线上流量尚待在具备驱动权限的 Windows 环境完成实测。

参考：[WinDivert 2.2 文档](https://reqrypt.org/windivert-doc.html)、[WFP 过滤层参考](https://learn.microsoft.com/en-us/windows/win32/fwp/filtering-conditions-available-at-each-filtering-layer)。
