# 引擎日志

`rustgfw-core` 通过 `tracing` 发布结构化事件，不直接持有文件或终端句柄；嵌入核心库的调用方可自行安装 subscriber。`rustgfw` CLI 默认将日志输出到标准错误（stderr），默认级别为 `info`。

## 级别与格式配置

可通过全局参数或环境变量控制日志输出（CLI 参数优先于环境变量）：

- 级别过滤：`--log-level <FILTER>` 或 `RUST_LOG`，支持标准 `EnvFilter` 语法，如 `--log-level rustgfw_core=debug` 或 `--log-level warn`。
- 输出格式：`--log-format text|json` 或 `RUSTGFW_LOG_FORMAT=json`（默认 `text`；`json` 每行输出一条 JSON 事件）。

## 主要事件说明

- **`debug` — `rule hit recorded`**：规则图某条规则在同一作用域内首次命中时记录一次，包含 `flow_id`、`event_seq`、`rule_id`、`scope` 及可选的 `stream_scope`。
- **`debug` — `application rule matched`**：裁决出有效动作时记录 `priority`、`candidates`（候选动作数）和 `via`（满足依赖的规则 ID；`||` 依赖记录首个成立分支）。
- **`info` — 阻断/改包裁决**：首次阻断 TCP/UDP 流、HTTP/3 请求流，或执行 UDP 丢包与载荷替换时记录 `rule_id`、`priority`、`via`、`flow_id`、`event_seq`、`stream_scope`、动作及可见端点。
- **`warn` — 容量与解析异常**：检查流表满、TCP 重组冲突/超限、畸形报文时记录告警。
- **`debug` — 传输层与解析状态**：静态传输策略裁决、协议分析器提前停止等诊断信息。

出于隐私与安全考虑，日志中不输出原始载荷字节、HTTP 头部值或 QPACK 字段值。Linux 与 Windows 后端共享完全一致的核心日志结构。
