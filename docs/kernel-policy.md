# Linux 内核策略与卸载契约

Linux 后端通过 NFQUEUE 接收数据包，并在启用 `--nft <input|output|forward>` 时由进程自动管理一张独占 `nftables` `inet` 表，将静态传输规则和动态 TCP 阻断下沉到内核路径。

## 托管队列生命周期

典型用法：

```bash
rustgfw nfqueue -q 100 --nft output --dns-name blocked.test
```

- 不指定 `--nft` 时，进程按外部规则模式运行，由外部防火墙规则自行把目标流量送入指定队列。
- 指定 `--nft` 时，进程先绑定 NFQUEUE 再以单个 `nft -f -` 原子事务创建独占表（使用 `create` 拒绝重名表）；收到 `SIGINT`/`SIGTERM` 或启动失败时撤销该表。`SIGKILL` 或进程异常崩溃后需运维侧按表名清理残留。
- 静态有序传输规则（`--rule`）自动编译进内核表：`drop` 直接内核丢弃，`accept` 终止静态链并入队做应用层检查，`any` 展开为 TCP/UDP，未匹配流量按默认策略进入用户态。
- 接收超时 200 ms 仅用于轮询优雅退出信号，不影响包处理逻辑。`bypass_without_listener`（无监听者放行）与队列满拥塞策略是相互独立的配置，默认关闭。

## 动态 TCP 流阻断卸载

当应用层分析器或表达式规则对 TCP 流返回 `DropFlow` 时，Linux 后端提供两种内核卸载模式（UDP 阻断始终在用户态逐包执行）：

### 1. 默认模式：`(ct zone, ct id)` 超时集合

- 命中 `DropFlow` 时，NFQUEUE 先丢弃当前包，再由后台工作线程批量把 `(ct zone, ct id)` 写入本实例表的 `blocked_ct` 集合，位于静态规则与队列规则之前，双向直接内核丢弃后续 TCP 包。
- 集合项超时 120 秒，活跃阻断流在 115 秒后自动续期；集合写入失败时每秒最多重试一次，期间用户态继续逐包阻断。
- 被阻断流的初始 SYN 会重新送回用户态评估并撤销旧条目，防止 conntrack ID 复用误伤新连接；RST 会删除集合项并放行关闭包。
- 独立线程监听 `ct event set destroy` 清理已结束流的记录。若事件通道出现 `ENOBUFS`、`NLMSG_OVERRUN` 或消息损坏，后端会立即清空 `blocked_ct` 并停用 ID 卸载，回退到用户态逐包阻断，避免过期 ID 误伤新连接。
- 缺少有效 conntrack ID 时，流键回退为无序入出接口对与 packet mark，保持用户态逐包阻断。

### 2. `--ctmark` 模式：Conntrack Mark 动态阻断

```bash
rustgfw nfqueue -q 100 --nft forward --ctmark 0x80000000 -r rules.json
```

- 需配合 `--nft` 使用，值为部署者预留的单 bit 十六进制掩码（同时占用 packet mark 与 conntrack mark，须确保所在网络命名空间内无其他规则冲突）。
- 命中 `DropFlow` 时，NFQUEUE 将该 bit 写入当前包的 packet mark 并放行到下一优先级 nft hook；该 hook 将其 OR 进 conntrack mark 并丢弃当前包。后续双向 TCP 包按 conntrack mark 直接在内核丢弃；新连接的初始 SYN 与 RST 会清除该 bit 并放行。
- 该模式不调用逐流 `nft` 子进程，也不受 32 位 `nf_ct_get_id` 伪 ID 碰撞或方向性 zone 集合键限制，适合高并发生产部署。

## 核心卸载抽象

- `core::offload::Rule` 描述静态 TCP/UDP 协议与端口匹配，支持 `Drop`、`Inspect` 和 `BypassInspection`（跳过本引擎用户态检查）。
- `NftPolicy::replace` 在单次 `nft -f -` 事务内删除旧表并重建新表，避免中间出现空规则窗口。

参考：[nftables 原子替换](https://wiki.nftables.org/wiki-nftables/index.php/Atomic_rule_replacement)、[Linux `nf_conntrack_core.c`](https://github.com/torvalds/linux/blob/master/net/netfilter/nf_conntrack_core.c)。
