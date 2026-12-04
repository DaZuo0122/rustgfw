# Architecture

RustGFW is a packet and protocol inspection engine built for Linux NFQUEUE, Windows WinDivert, and pre-decrypted stream adapters. Linux is the primary development and testing target; the Windows backend compiles and passes unit and mock integration tests, while live WinDivert driver and WFP traffic validation is still in progress.

See [Protocol Coverage](protocol-coverage.md) for supported protocols and [Expression Rules](rules.md) for rule syntax and available fields.

## Workspace Layout

- **`rustgfw-core`**: Platform-independent packet parsing, TCP reassembly, protocol analyzers, cross-layer behavioral analyzers, the expression rule graph engine, and the `Inspect` / `Engine` APIs. Backends isolate traffic domains through `FlowScope`, keeping the core free of platform metadata such as conntrack IDs or WinDivert addresses.
- **`rustgfw-linux`**: Pure-Rust NFQUEUE receive/verdict loop (built on `nfq` netlink with a local patch adding conntrack zone parsing, zero C/C++ dependencies) and managed `nftables` kernel policy/offload.
- **`rustgfw-windows`**: Network- and forward-layer capture and reinjection via WinDivert 2.2 DLL. Network mode integrates with Windows Filtering Platform (WFP) for static prefix blocking and dynamic flow blocking; forward mode uses a higher-priority WinDivert `DROP` handle for static prefix drops. See [Windows Backend](windows-backend.md).
- **Root binary `rustgfw`**: Platform-aware `clap` CLI exposing `nfqueue` (`nfq`) on Linux, `windivert` (`wd`) on Windows, and shared `decoded-http3` (`h3`), `check`, and `fields` subcommands across all platforms.

## Packet Processing and Offload Pipeline

### Core Pipeline

Every packet passes through ordered static transport rules (`core::rules::Rules`) before entering the application-layer inspector (`core::inspect::Inspect`):

1. **TCP reassembly and analyzers**: `core::tcp` handles in-order byte delivery, out-of-order buffering, duplicate trimming, and sequence wrap-around. Conflicting overlaps or flows exceeding the per-direction reorder budget (16 KiB default, tunable via `--reorder-bytes`) are blocked immediately. The engine runs three classes of TCP analyzers:
   - **Unidirectional stream analyzers** (`AnalyzerRule`): TLS ClientHello/ServerHello, DNS over TCP, SSH banners.
   - **Bidirectional stream analyzers** (`BidirectionalAnalyzerRule`): HTTP/1 (pipelining, chunked encoding, `Upgrade`), cleartext HTTP/2 (h2c), sing-mux (`h2mux`/`smux`/`yamux`), Xray Mux.Cool, SOCKS4/4a/5, cleartext VLESS, OpenVPN TCP, FET, Trojan length-sequence tree, and outer `TlsBehavior`.
   - **Pre-reassembly packet analyzers** (`TcpPacketRule`): `TcpShape` and `TcpRtt`, preserving original packet boundaries and capture timestamps.
2. **UDP analyzers**:
   - **Single-datagram analyzers** (`DatagramRule`): fast-path DNS on port 53.
   - **Bidirectional UDP stream analyzers** (`UdpStreamRule`): expression DNS, WireGuard, OpenVPN UDP, QUIC v1/v2 Client/Server Initial (with Retry integrity verification), DTLS 1.2/1.3, `UdpShape`, and `UdpBehavior`.
3. **Demand-driven activation and conservative admission**: Analyzers are mounted lazily based on the fields referenced by loaded rules. Before allocating an inspection flow, the engine checks whether the current packet or future reverse packets can match any rule; unrelated traffic is passed through without consuming inspection table slots.
4. **Actions and payload modification**: Expression rules support `allow`, `allow_flow`, `block`, `drop_packet`, and `replace_udp_payload`. `Policy::decide` can return a rewritten IP packet (with recalculated IP/UDP lengths and checksums) for NFQUEUE or WinDivert reinjection.

### Linux NFQUEUE and Kernel Offload

Typical invocation:

```bash
rustgfw nfqueue -q 100 --nft forward -r rules.json --reorder-bytes 128k
```

- **Decoupled receive/verdict loop**: A dedicated receiver thread reads continuously from the netlink socket into a 4096-entry user-space channel while the policy thread issues verdicts over a duplicated descriptor, preventing rule evaluation or `nft` calls from stalling packet intake. Queue overruns (`ENOBUFS`) emit rate-limited warnings without crashing.
- **Static offload**: Passing `--nft input|output|forward` binds the queue first, then atomically creates an owned `inet` table compiling static transport rules into `nftables`, and deletes the table on `SIGINT`/`SIGTERM`.
- **Dynamic TCP offload**:
  - By default, blocked TCP flows are added in batches by a background worker to a `(ct zone, ct id)` timeout set (120 s timeout, refreshed at 115 s), while a conntrack event listener cleans up destroyed flows. On `ENOBUFS` or `NLMSG_OVERRUN`, the kernel set is flushed and blocking falls back to user space.
  - Passing `--ctmark 0x80000000` (single-bit mask, requires `--nft`) switches to conntrack-mark blocking, avoiding per-flow `nft` invocations and 32-bit conntrack ID collision issues.
  - Initial SYN packets for blocked flows return to user space for fresh evaluation so reused metadata never blocks new connections; RST packets clear the kernel entry and pass through.
  - UDP blocks always execute per packet in user space.
  - See [Linux Kernel Policy and Offload](kernel-policy.md) for the full contract.

### Decoded Stream Ingestion

For proxies or decryption adapters that already hold plaintext application streams, the core exposes two direct entry points that bypass packet parsing and kernel policy while reusing the same analyzers and rule engine:

- `Inspect::feed_decoded`: feeds ordered bidirectional decrypted bytes keyed by `(FlowScope, stream_id)`.
- `Inspect::feed_http3`: maintains a connection-level QPACK dynamic table per `FlowScope` and correlates HTTP/3 requests and responses by QUIC stream ID. The CLI exposes this directly via `rustgfw decoded-http3 -r rules.json`; see [Decoded HTTP/3 Stream Input](decoded-streams.md).

### Policy Replacement Boundary

`Engine::replace_policy` swaps the user-space policy and resets flow caches cleanly between packets. Updating kernel static tables and already-offloaded flows (especially single-bit `--ctmark` entries) requires backend-specific coordination, and the CLI does not yet expose hot-reload.

## Resource Budgets and Defaults

Linux and Windows subcommands share the same resource limits. Byte flags accept `k`/`m`/`g` suffixes (for example `--reorder-bytes 128k`):

| Flag | Default | Description |
| --- | --- | --- |
| `--inspect-flows` | `16384` | Combined flow-table cap for TCP and stateful UDP inspection |
| `--transport-flows` | `65536` | Cache cap for static transport-layer decisions |
| `--flow-idle` | `120` s | Idle timeout for both transport cache and inspection flow table |
| `--reorder-bytes` | `16384` | Per-direction TCP out-of-order buffer limit (`128k` recommended with `tls_behavior.*`) |
| `--http-header-bytes` | `16384` | Maximum buffered bytes for a single HTTP/1 request or response header |
| `--tls-buffer-bytes` | `131072` | Maximum buffered bytes for a TLS handshake message |
| `--dns-message-bytes` | `65535` | Maximum buffered bytes for a single DNS-over-TCP message |
| `--ssh-banner-bytes` | `1024` | Maximum bytes read per direction for an SSH identification banner |

IPv6 extension header chains are traversed automatically. Atomic fragments are parsed normally; all other IP fragments are dropped by default (on Linux, conntrack reassembly should run before NFQUEUE). Non-TCP/UDP traffic receives the configured default policy verdict.

## Roadmap

1. Long-running Linux high-concurrency stress testing: queue congestion behavior, directional conntrack zone edge cases, and hitless config reload.
2. Live Windows validation with signed WinDivert drivers and real WFP traffic, plus dynamic forward-layer offload.
3. Expanded outer behavioral coverage for additional QUIC proxy transports (MASQUE, ShadowQUIC) and multi-hop chained proxies.

> References: interfaces take inspiration from the read-only reference repositories `references/opengfw` and `references/gfw-rs`. The Trojan length-sequence decision tree is ported from OpenGFW under [MPL-2.0](../licenses/MPL-2.0.txt).
