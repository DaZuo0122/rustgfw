> RustGFW is built for network security research, evaluating the resilience of circumvention protocols, and benign personal use such as home network filtering, ad blocking, or parental controls.
> Deep packet inspection and traffic fingerprinting are dual-use techniques that can be misused to restrict access to information. We strongly oppose state censorship, mass surveillance, and commercial censorship tooling, and this project is never intended to enable or assist them. Please use it only for lawful research or harmless private purposes.

# RustGFW

**[English Docs](docs/en/architecture.md)** · **[中文文档](docs/architecture.md)**

RustGFW is a Rust packet inspection and protocol filtering engine for Linux NFQUEUE, Windows WinDivert, and decrypted stream adapters, inspired by [OpenGFW](https://github.com/apernet/OpenGFW).

> [!CAUTION]
> This project is still under active early development. Rule schemas, behavioral thresholds, and CLI flags may evolve, and the Windows WinDivert/WFP backend still needs live driver testing. Use at your own risk.

## Features

- **IPv4 / IPv6 & stateful TCP reassembly**
  - Out-of-order buffering, duplicate trimming, sequence wrap-around, and configurable per-direction reorder budgets
  - Strict overlap/conflict handling and demand-driven flow admission (unrelated traffic passes through without consuming inspection slots)
- **Protocol & multiplexer analyzers**
  - HTTP/1 (pipelining, chunked, `Upgrade`), cleartext HTTP/2 (h2c), decoded HTTP/3 (QPACK), DNS (UDP/TCP), TLS 1.2/1.3, QUIC v1/v2 (with Retry integrity verification), DTLS 1.2/1.3, SSH, SOCKS4/4a/5, cleartext VLESS, WireGuard, OpenVPN (TCP/UDP)
  - Proxy multiplexers: `sing-mux` (`h2mux` / `smux` / `yamux`, including v1 padding stripping) and Xray `Mux.Cool`
- **Encrypted-tunnel & cross-layer behavioral detection**
  - Fully encrypted traffic (`fet.*`) randomness heuristics ([USENIX Security '23](https://gfw.report/publications/usenixsecurity23/en/)) and Trojan length-sequence tree (`trojan.*`)
  - Outer TLS behavior (`tls_behavior.*`) and TCP cross-layer RTT divergence (`tcp_rtt.*`) for TLS-wrapped proxies such as **AnyTLS** (with padding & connection reuse) and **Trojan** ([USENIX Security '24](https://www.usenix.org/conference/usenixsecurity24/presentation/xue-fingerprinting), [NDSS '25](https://www.ndss-symposium.org/wp-content/uploads/2025-966-paper.pdf))
  - Post-handshake QUIC/UDP behavioral analysis (`udp_behavior.*`, `udp_shape.*`) covering **Hysteria2** (plain, Salamander, Gecko) and **TUIC v5** (TCP & UDP-relay) across ISP UDP QoS, 120–200 ms transoceanic links, and post-migration pure 1-RTT 5-tuples
- **Expression rule engine**
  - Dependency graphs (`requires`), reusable named snippets (`expressions`), priorities (`1`–`5`), substream scopes (`http2`/`http3`/`sing_mux`/`mux_cool`), freshness checks (`fresh.*`), and actions (`allow`, `allow_flow`, `block`, `drop_packet`, `replace_udp_payload`)
  - Offline rule validation (`rustgfw check`) and field listing (`rustgfw fields`)
- **Kernel offload & platform backends**
  - **Linux (`nfqueue`)**: Pure-Rust netlink NFQUEUE loop, managed `nftables` static rule offload, and dynamic TCP flow offload via `(ct zone, ct id)` sets or `--ctmark`
  - **Windows (`windivert`)**: WinDivert 2.2 network/forward capture with WFP static prefix & dynamic host flow offload (unit/mock tested; live driver validation in progress)
  - **Decoded stream adapters (`decoded-http3`)**: Feed decrypted streams directly into the core analyzers and rule engine via library APIs or JSON-lines IPC

## Use Cases

- Network security & censorship/anti-censorship research
- Traffic visibility and passive protocol analysis (log-only mode)
- Home router / gateway filtering, ad blocking, and parental controls
- Abuse prevention and egress policy enforcement on proxy/VPN servers
- Testing proxy obfuscation resilience against stateful DPI and cross-layer timing signals

## Quick Start

### Build

Requires a recent Rust toolchain (edition 2024):

```bash
cargo build --release
```

### Validate Rules & Inspect Fields

```bash
# Check rule syntax, dependency graph, and active analyzers
rustgfw check rules.json

# List all available expression fields (optionally filtered)
rustgfw fields --proto udp --analyzer udp_behavior
```

### Run on Linux (NFQUEUE + Managed `nftables`)

```bash
# Inspect forwarded traffic on queue 100 with a managed nftables table and ctmark offload
sudo rustgfw nfqueue -q 100 --nft forward --ctmark 0x80000000 -r rules.json --reorder-bytes 128k

# Quick host/SNI/DNS filtering without writing a rule file
sudo rustgfw nfqueue -q 100 --nft output --tls-sni blocked.test --dns-name blocked.test
```

### Run on Windows (WinDivert)

```powershell
# Capture host traffic using WinDivert 2.2 (requires Administrator privileges)
rustgfw windivert --dll WinDivert.dll --layer network -r rules.json
```

### Run Decoded HTTP/3 Mode (Cross-Platform)

```bash
# Read newline-delimited decrypted HTTP/3 stream events from stdin
rustgfw decoded-http3 -r rules.json < events.jsonl
```

## Workspace Structure

```text
.
├── src/                # Platform-aware clap CLI binary (rustgfw)
├── crates/
│   ├── core/           # Platform-independent packet parser, TCP reassembly, analyzers, rule engine
│   ├── linux/          # Pure-Rust NFQUEUE loop + nftables / conntrack offload
│   └── windows/        # WinDivert 2.2 capture + WFP offload
└── docs/               # Chinese (docs/) and English (docs/en/) documentation
```

## Documentation

| Topic | English | 中文 |
| --- | --- | --- |
| Architecture & Resource Budgets | [architecture.md](docs/en/architecture.md) | [architecture.md](docs/architecture.md) |
| Protocol Coverage | [protocol-coverage.md](docs/en/protocol-coverage.md) | [protocol-coverage.md](docs/protocol-coverage.md) |
| Expression Rules & Field Reference | [rules.md](docs/en/rules.md) | [rules.md](docs/rules.md) |
| Outer Traffic Shape & Cross-Layer Behavior | [outer-fingerprints.md](docs/en/outer-fingerprints.md) | [outer-fingerprints.md](docs/outer-fingerprints.md) |
| Hysteria2, TUIC & QUIC Visibility | [hysteria2-quic.md](docs/en/hysteria2-quic.md) | [hysteria2-quic.md](docs/hysteria2-quic.md) |
| QUIC Connection Migration | [quic-migration.md](docs/en/quic-migration.md) | [quic-migration.md](docs/quic-migration.md) |
| Linux Kernel Policy & Offload | [kernel-policy.md](docs/en/kernel-policy.md) | [kernel-policy.md](docs/kernel-policy.md) |
| Windows Backend (WinDivert / WFP) | [windows-backend.md](docs/en/windows-backend.md) | [windows-backend.md](docs/windows-backend.md) |
| Multiplexed Protocols & Decoded Streams | [multiplexing.md](docs/en/multiplexing.md) | [multiplexing.md](docs/multiplexing.md) |
| Decoded HTTP/3 Stream Input | [decoded-streams.md](docs/en/decoded-streams.md) | [decoded-streams.md](docs/decoded-streams.md) |
| Engine Logging | [logging.md](docs/en/logging.md) | [logging.md](docs/logging.md) |

## Credits & References

- Inspired by [OpenGFW](https://github.com/apernet/OpenGFW) and `gfw-rs`. The Trojan length-sequence decision tree is ported from OpenGFW under [MPL-2.0](docs/licenses/MPL-2.0.txt).
- Behavioral and statistical analyzers build on public measurement and fingerprinting research: [IMC 2020](https://gfw.report/publications/imc20/en/), [USENIX Security 2023](https://gfw.report/publications/usenixsecurity23/en/), [USENIX Security 2024](https://www.usenix.org/conference/usenixsecurity24/presentation/xue-fingerprinting), [NDSS 2025](https://www.ndss-symposium.org/wp-content/uploads/2025-966-paper.pdf), and [USENIX Security 2025](https://gfw.report/publications/usenixsecurity25/data/paper/quic-sni.pdf).
