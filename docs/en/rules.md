# Expression Rules

The Linux (`nfqueue`), Windows (`windivert`), and `decoded-http3` commands load JSON expression rule files via `-r <path>` (aliases `--rules` / `--rules-file`). Each rule has a unique `id` and matching condition `expr`, and can chain multi-packet, bidirectional, or cross-substream logic through `requires`.

Use `rustgfw check <rules.json>` to validate syntax, dependency graphs, and enabled analyzers offline, and `rustgfw fields` to list all supported fields.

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

Typical invocation: `rustgfw nfqueue -q 100 --nft forward -r rules.json`. Static transport rules (`--rule`) always run before expression rules. Hot-reload is not yet exposed in the CLI.

## Dependencies, Scopes, and Priorities

This example records a DNS query on a UDP flow and drops the matching response packet when it arrives:

```json
{
  "rules": [
    { "id": "query_seen", "expr": "proto == udp && fresh.dns.qname == blocked.test && dns.qr == query" },
    { "id": "drop_answer", "requires": "query_seen", "expr": "proto == udp && fresh.dns.qname == blocked.test && dns.qr == response", "action": "drop_packet", "priority": 2 }
  ]
}
```

- **Dependency graph (`requires`)**: Accepts rule IDs combined with `&&`, `||`, and parentheses, e.g. `(query_seen || fallback_seen) && server_seen`. Rules are evaluated in topological order regardless of file order; load-time validation catches unknown IDs, duplicates, cycles, and incompatible scopes. Rules without an `action` act as persistent state markers (hits are sticky within their scope, so negation is not supported in `requires`).
- **Named snippets (`expressions`)**: Reference reusable expressions with `@name`; expanded recursively at load time with cycle detection.
- **Priority (`priority`)**: Integer `1`–`5`, default `3`. When multiple actionable rules fire together, the lowest priority number wins (file order breaks ties) while all other hits are still recorded.
- **Scope (`scope`)**: Defaults to `flow` (outer connection or UDP session). Set to `http2.stream_id`, `http3.stream_id`, `sing_mux.stream_id`, or `mux_cool.session_id` for per-substream state. Substream rules run only when the current batch updates that stream ID and may depend on rules in the same substream or outer `flow` scope. On raw TCP paths, `block` still terminates the outer TCP connection; on decoded HTTP/3 paths, verdicts apply per request stream.

## Expression Syntax

- Logical operators: `!`, `&&`, `||`, and parentheses (in decreasing precedence).
- Literals: bare tokens or double-quoted strings (supports `\"`, `\\`, `\n`, `\r`, `\t`).
- Comparisons:
  - Strings and payloads: `==`, `!=`, `contains`, `starts_with`, `ends_with`. Hostname/domain fields are ASCII case-insensitive; `http.method`, `http.target`, `tls.alpn`, `tls.server_alpn`, `quic.alpn`, `dtls.alpn`, `dtls.server_alpn`, and payloads are case-sensitive.
  - Numbers (ports, `payload.len`, and decimal observation fields): `==`, `!=`, `<`, `<=`, `>`, `>=` (unsigned integer comparison; missing fields evaluate to false).
  - IP / CIDR: `==`, `!=`, `in` (IPv4 and IPv6 CIDR).
  - Existence and freshness: `field exists` checks that at least one value is present; `fresh.<field>` requires the field to have been updated by the current packet or batch (handy for per-packet actions so stale observations do not re-trigger).
  - `field != value` is equivalent to `!(field == value)`, which is true when `field` is absent. Write `field exists && field != value` to require presence.

## Available Fields

### Transport and Raw Payload

| Field | Example | Description |
| --- | --- | --- |
| `proto` | `proto == tcp` / `udp` | Transport protocol |
| `src.port`, `dst.port`, `origin.port`, `target.port` | `dst.port >= 1024 && dst.port < 65535` | Current packet or flow-initiating ports |
| `src.ip`, `dst.ip`, `origin.ip`, `target.ip` | `src.ip in 10.0.0.0/8` | Single IP or IPv4/IPv6 CIDR |
| `reverse` | `reverse == true` | Whether the packet travels opposite to flow origin |
| `payload`, `payload_hex`, `payload.len` | `payload_hex starts_with 0x00ff && payload.len >= 32` | Transport payload as text/hex bytes and byte length |

### Application Protocol Fields

| Field | Example | Description |
| --- | --- | --- |
| `http.host`, `http.method`, `http.target`, `http.request_version`, `http.status`, `http.response_version` | `http.method == CONNECT && http.target ends_with :443` | Cleartext HTTP/1 request line, Host/authority, and response status; restores pipelined request context and skips fixed-length / chunked bodies |
| `http.upgrade_offer`, `http.upgrade_selected` | `http.upgrade_offer == websocket && fresh.http.upgrade_selected == websocket` | Cleartext HTTP/1.1 `Upgrade` offers and 101 selections (requires `Connection: Upgrade`) |
| `http2.stream_id`, `http2.method`, `http2.path`, `http2.authority`, `http2.status` | `http2.path == /blocked && fresh.http2.status == 404` | Cleartext h2c frames and HPACK pseudo-headers; responses restore request fields by stream ID |
| `http3.stream_id`, `http3.method`, `http3.path`, `http3.authority`, `http3.status`, `http3.request_header_name`, `http3.response_header_name` | `http3.path == /auth && fresh.http3.status == 233` | Decoded HTTP/3 request stream fields (`decoded-http3` / `Inspect::feed_http3`; regular headers record names only) |
| `mux_cool.session_id`, `mux_cool.status`, `mux_cool.network`, `mux_cool.host`, `mux_cool.port` | `mux_cool.host == blocked.test && fresh.mux_cool.status == keep` | Cleartext Xray Mux.Cool session ID, frame status, and target; responses inherit `New` target context |
| `sing_mux.version`, `sing_mux.protocol`, `sing_mux.padding`, `sing_mux.stream_id`, `sing_mux.frame`, `sing_mux.network`, `sing_mux.host`, `sing_mux.port` | `sing_mux.protocol == h2mux && fresh.sing_mux.host == example.org` | Cleartext sing-mux (`h2mux`/`smux`/`yamux`) header, padding stripping, and substream target |
| `dns.id`, `dns.qr`, `dns.opcode`, `dns.qname`, `dns.qtype`, `dns.rcode`, `dns.answer_ipv4`, `dns.answer_ipv6`, `dns.answer_cname` | `dns.qname == example.test && fresh.dns.answer_ipv4 in 203.0.113.0/24` | UDP/TCP port 53 DNS fields and class-IN answers (`qtype` reported for single-question messages) |
| `tls.sni`, `tls.alpn`, `tls.supported_version`, `tls.ech_extension`, `tls.server_version`, `tls.server_cipher`, `tls.server_alpn` | `tls.alpn == h2 && fresh.tls.server_version == 0x0304` | TCP TLS ClientHello/ServerHello fields (handles HelloRetryRequest and compatibility CCS; TLS 1.3 server ALPN is encrypted) |
| `tls.client_legacy_version`, `tls.client_random`, `tls.client_session_id`, `tls.client_session_id_len`, `tls.client_compression_methods`, `tls.client_cipher_suite(s)`, `tls.client_extension(s)`, `tls.client_supported_group(s)`, `tls.client_signature_algorithm(s)`, `tls.client_key_share_group(s)` (plus `_no_grease` variants) | `tls.client_cipher_suites_no_grease == "0x1301,0x1302"` | Ordered ClientHello handshake lists; `_no_grease` strips RFC 8701 GREASE values. Matching suffixes also apply to `quic.tls_client_*` and `dtls.client_*` |
| `quic.version`, `quic.sni`, `quic.alpn`, `quic.tls_supported_version`, `quic.ech_extension`, `quic.transport_parameters`, `quic.datagram_max_size`, `quic.server_version`, `quic.server_cipher`, `quic.retry_integrity_valid` | `fresh.quic.alpn == h3 && quic.datagram_max_size > 0` | QUIC v1/v2 Client/Server Initial fields and Retry integrity check on any UDP port (up to 8 packets per direction) |
| `quic.transport_parameter_id(s)` (plus `_no_grease`), `quic.max_idle_timeout_ms`, `quic.max_udp_payload_size`, `quic.initial_max_*`, `quic.ack_delay_exponent`, `quic.max_ack_delay_ms`, `quic.disable_active_migration`, `quic.active_connection_id_limit` | `quic.initial_max_data >= 1000000 && quic.max_idle_timeout_ms <= 30000` | Explicit QUIC transport parameter order and integer values from ClientHello |
| `dtls.sni`, `dtls.alpn`, `dtls.supported_version`, `dtls.ech_extension`, `dtls.client_cookie_present`, `dtls.hello_verify`, `dtls.server_version`, `dtls.server_cipher`, `dtls.server_alpn` | `proto == udp && fresh.dtls.sni == blocked.test` | DTLS 1.2/1.3 epoch-0 cleartext handshake on any UDP port (supports fragmentation and cookie exchange) |
| `ssh.protocol`, `ssh.software`, `ssh.banner` | `fresh.ssh.software contains "OpenSSH"` | First SSH banner in either direction on any TCP port (bounded by `--ssh-banner-bytes`) |
| `socks.version`, `socks.command`, `socks.target_type`, `socks.target_host`, `socks.target_port`, `socks.auth` | `socks.target_host ends_with ".example.com"` | SOCKS4/4a/5 client requests on any TCP port (credentials are never logged) |
| `vless.candidate`, `vless.command`, `vless.target_type`, `vless.target_host`, `vless.target_port`, `vless.addons_length` | `proto == tcp && vless.candidate == true && vless.target_host == blocked.test` | Cleartext VLESS v0 header parser (UUID is never logged) |
| `wireguard.type`, `wireguard.sender_index`, `wireguard.receiver_index`, `wireguard.receiver_matched`, `wireguard.counter` | `wireguard.receiver_matched == true` | WireGuard packet shapes and correlation against the last 6 reverse sender indices on any UDP port |
| `openvpn.stage`, `openvpn.client_reset`, `openvpn.server_reset`, `openvpn.opcode`, `openvpn.tx_packets`, `openvpn.rx_packets` | `openvpn.stage == handshake && openvpn.server_reset == 8` | OpenVPN bidirectional hard-reset handshake on TCP/UDP and UDP data-stage counters |

### Outer Shape and Cross-Layer Behavioral Fields

See [Outer Traffic Shape and Cross-Layer Behavior](outer-fingerprints.md) for details:

| Field | Example | Description |
| --- | --- | --- |
| `fet.candidate`, `fet.sample_len`, `fet.average_popcount_milli`, `fet.printable_per_mille`, `fet.first_six_printable`, `fet.longest_printable_run`, `fet.tls_http_prefix` | `proto == tcp && fet.candidate == true && fet.sample_len >= 32` | First-chunk TCP randomness heuristic (up to 8192 B) |
| `trojan.candidate`, `trojan.seq1`–`trojan.seq4` | `proto == tcp && trojan.candidate == true && trojan.seq1 >= 200` | First four alternating byte counts after client CCS plus decision tree ported from OpenGFW ([MPL-2.0](../licenses/MPL-2.0.txt)) |
| `tcp_shape.*` (first-packet stats, `signed_lengths`, `signed_bursts`, `handshake_rtt_us`, `timed_bursts`, `size_trigram`, `gaps_us`, etc.) | `tcp_shape.first_random_like == true && fresh.tcp_shape.packet_count >= 3` | Pre-reassembly packet shape and RTT-segmented bursts over the first 16 payload-bearing TCP packets |
| `tcp_rtt.transport_median_us`, `application_estimate_us`, `diff_us`, `ratio_milli`, `sustained_diff_us`, `sustained_ratio_milli`, `completed_pairs`, `transport_samples`, `correlation_peak_milli` | `proto == tcp && tcp_rtt.sustained_diff_us >= 15000 && tcp_rtt.sustained_ratio_milli >= 1500` | Transport ACK RTT vs. cross-layer Laplace application RTT sustained diff/ratio over the first 256 TCP payload packets |
| `tls_behavior.*` (outer handshake RTT, early medium-record splits, normalized first-large-reply delay, `nested_handshake_turns`, `control_framed_nested_turns`, `short_reply_*`) | `proto == tcp && tls_behavior.max_client_burst_medium_records >= 3 && tls_behavior.nested_handshake_turns >= 1` | O(1) sliding-window behavioral signals over the first 2048 outer TLS application records; pair with `--reorder-bytes 128k` |
| `udp_shape.*` (first-packet stats, `first_quic_initial_shape`, `short_header_*`, `quic_*_datagrams`, `origin_first_*`, `fragmented_random_candidate`, `gaps_us`, etc.) | `proto == udp && udp_shape.fragmented_random_candidate == true && udp_shape.origin_first_run <= 8` | First-16-datagram randomness, QUIC header shapes, CID prefix matching, and Gecko fragmentation candidate |
| `udp_behavior.quic_initial_seen`, `outer_downstream_rtt_us`, `outer_rtt_us`, `ack_rtt_median_us`, `data_rtt_median_us`, `ack_before_data_turns`, `ack_data_gap_median_us`, `sustained_rtt_diff_us`, `sustained_rtt_ratio_milli`, `nested_handshake_turns`, `slow_nested_handshake_turns`, `first_nested_delay_rtt_milli` | `proto == udp && udp_behavior.nested_handshake_turns >= 1 && udp_behavior.ack_before_data_turns >= 2 && udp_behavior.ack_data_gap_median_us >= 15000` | Post-handshake standalone ACK-to-data gaps, burst-coalesced cross-layer Laplace RTT, and nested handshake turns over the first 2048 UDP datagrams across standard QUIC, obfuscated wrappers, and migrated 1-RTT flows |

## Actions

| Action | Behavior |
| --- | --- |
| `allow` | On TCP batched messages (HTTP/1, h2c, DNS, mux), allows only the current message and keeps inspecting subsequent messages; on non-batched TCP, UDP, and HTTP/3 streams, ends application inspection |
| `allow_flow` | Ends application inspection for the entire TCP connection, UDP flow, or HTTP/3 stream |
| `block` | Blocks the entire TCP/UDP flow (with Linux TCP kernel offload when enabled) or blocks the logical stream on decoded inputs |
| `drop_packet` | Drops only the current datagram on UDP; blocks the entire flow on TCP |
| `replace_udp_payload` | UDP only; replaces the payload with `replacement` (UTF-8) or `replacement_hex` (hex bytes) and recalculates checksums; ignored on TCP |

Malformed packets reported by a UDP analyzer drop that datagram immediately without evaluating expression rules, while subsequent datagrams continue to be inspected.
