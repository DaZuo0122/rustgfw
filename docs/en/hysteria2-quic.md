# Hysteria2, TUIC, and QUIC Visibility

Hysteria2 runs over standard QUIC and QUIC DATAGRAM, authenticates via HTTP/3 `POST /auth` (returning status `233`), masquerades unauthenticated requests as a normal HTTP/3 site, and mimics Chrome's QUIC handshake parameters by default. TUIC v5 likewise uses standard QUIC with either custom or `h3` ALPN, optional `0-RTT`, and three UDP-relay modes (`native` DATAGRAM, `quic` unidirectional streams, and `udp_over_stream`). Ports, ALPN, and `datagram_max_size` alone cannot separate either protocol from normal HTTP/3—post-handshake cross-layer behavior is required.

## Capabilities by Observation Layer

| Layer | Extracted Signals | Scope and Limits |
| --- | --- | --- |
| **Standard QUIC v1/v2 Initial** | Decrypts public Initial protection to extract SNI, ALPN, TLS extension lists, transport parameter integers, and `quic.datagram_max_size` | Useful for cleartext handshake filtering; default Hysteria2 mirrors Chrome's parameter set and shuffles extensions per startup, so treat handshake fields as auxiliary filters |
| **Early 16-datagram shape (`udp_shape.*`)** | Gecko 2–8 fragment first-flight candidate (`fragmented_random_candidate` + `origin_first_run <= 8`), Salamander equal-length random first flight, short-header and Initial CID prefix matching | Catches Gecko fragmentation during the opening flight; standard QUIC proxies still need post-handshake signals |
| **Post-handshake cross-layer behavior (`udp_behavior.*`)** | Outer handshake RTT (with Initial retransmit refresh and PTO fallback), standalone QUIC ACK vs. proxy data gap, burst-coalesced cross-layer Laplace RTT, and TLS-in-QUIC / QUIC-in-QUIC sliding-window nested handshake turns | Covers **Hysteria2** (plain BBR/Brutal, Salamander, Gecko) and **TUIC v5** (TCP proxy plus interactive HTTP/3, DNS, and RPC UDP-relay), including pure 1-RTT 5-tuples after connection migration. Zero-think-time direct HTTP/3 large POSTs to slow high-TTFB origins and high-rate VoIP streams (period `< RTT_pt`) represent physical isomorphism/aliasing boundaries |
| **Trusted decryption adapter (`feed_http3`)** | Parses decoded HTTP/3 request streams and connection-level QPACK dynamic tables, matching `POST /auth`, `hysteria-auth` header name, and status `233` directly | Requires the caller to supply decrypted ordered QUIC streams; passive NFQUEUE paths have no 1-RTT keys |

## Rule Templates

- **General WAN QUIC proxy (Hysteria2 all modes + TUIC TCP and HTTP/3 UDP-relay)**:
  ```text
  (udp_behavior.nested_handshake_turns >= 1 && udp_behavior.ack_before_data_turns >= 2 && udp_behavior.ack_data_gap_median_us >= 15000)
  || (udp_behavior.nested_handshake_turns >= 1 && udp_behavior.sustained_rtt_diff_us >= 15000 && udp_behavior.sustained_rtt_ratio_milli >= 2000)
  ```
- **Interactive pure UDP-relay (TUIC / Hysteria2 carrying DNS, RPC, or other non-TLS/QUIC datagrams)**:
  ```text
  udp_behavior.ack_before_data_turns >= 4 && udp_behavior.ack_data_gap_median_us >= 15000 && udp_behavior.sustained_rtt_diff_us >= 12000 && udp_behavior.sustained_rtt_ratio_milli >= 1250
  ```
- **Early Gecko fragmentation fast path**:
  ```text
  udp_shape.fragmented_random_candidate == true && udp_shape.origin_first_run <= 8
  ```
- **Decoded HTTP/3 auth shape** (`decoded-http3` / `feed_http3`):
  ```text
  fresh.http3.status == 233 && http3.method == POST && http3.path == /auth && http3.authority == hysteria && http3.request_header_name == hysteria-auth
  ```

## References

- [Hysteria2 Protocol Spec](https://v2.hysteria.network/docs/developers/Protocol/), [TUIC v5 Spec](https://github.com/tuic-protocol/tuic/blob/master/SPEC.md)
- [RFC 9001 (QUIC TLS)](https://www.rfc-editor.org/rfc/rfc9001.html), [RFC 9221 (QUIC DATAGRAM)](https://www.rfc-editor.org/rfc/rfc9221.html), [RFC 9312 (QUIC Manageability)](https://www.rfc-editor.org/rfc/rfc9312.html)
- [USENIX Security 2025: QUIC SNI Filtering](https://gfw.report/publications/usenixsecurity25/data/paper/quic-sni.pdf), [NDSS 2025: Cross-Layer RTT Fingerprinting](https://www.ndss-symposium.org/wp-content/uploads/2025-966-paper.pdf), [Brutal Congestion Control Analysis](https://ensa.fi/papers/congestion.pdf)
- See [QUIC Connection Migration](quic-migration.md) for migration state handling.
