# Engine Logging

`rustgfw-core` emits structured events via `tracing` without owning any file or terminal handles, letting embedders install their own subscriber. The `rustgfw` CLI writes logs to stderr at `info` level by default.

## Level and Format Configuration

Both global CLI flags and environment variables are supported (CLI flags take precedence):

- Level filter: `--log-level <FILTER>` or `RUST_LOG` using standard `EnvFilter` syntax (e.g., `--log-level rustgfw_core=debug` or `--log-level warn`).
- Output format: `--log-format text|json` or `RUSTGFW_LOG_FORMAT=json` (defaults to `text`; `json` emits one JSON event per line).

## Key Events

- **`debug` — `rule hit recorded`**: Logged once per scope when a rule first fires, including `flow_id`, `event_seq`, `rule_id`, `scope`, and optional `stream_scope`.
- **`debug` — `application rule matched`**: Logged when an actionable rule wins arbitration, including `priority`, `candidates`, and `via` (satisfied dependency IDs; `||` records the first satisfied branch).
- **`info` — block / rewrite verdicts**: Logged on first TCP/UDP flow block, HTTP/3 stream block, UDP packet drop, or UDP payload rewrite with `rule_id`, `priority`, `via`, `flow_id`, `event_seq`, `stream_scope`, action, and visible endpoints.
- **`warn` — capacity and parse warnings**: Logged on inspection table saturation, TCP reassembly conflicts or reorder overflows, and malformed packets.
- **`debug` — transport and parser diagnostics**: Static transport verdicts and early analyzer stops.

For privacy and safety, logs never print raw payload bytes, HTTP header values, or QPACK field values. Linux and Windows backends emit the exact same core event schema.
