# Outer Traffic Shape and Cross-Layer Behavior

When a proxy runs inside TLS, QUIC, or a custom encrypted tunnel, a passive observer cannot read application plaintext, yet packet lengths, record boundaries, directional turns, and cross-layer RTT still reveal clear structural and timing patterns. RustGFW factors these observables into demand-driven analyzers exposed as generic numeric and boolean rule fields.

## Research Background

- **First-packet randomness heuristics** ([IMC 2020](https://gfw.report/publications/imc20/en/), [USENIX Security 2023](https://gfw.report/publications/usenixsecurity23/en/)): Average popcount, printable ratio, byte entropy, and plaintext prefixes filter out normal cleartext and standard protocols to surface fully encrypted candidates.
- **Nested TLS fingerprinting** ([USENIX Security 2024](https://www.usenix.org/conference/usenixsecurity24/presentation/xue-fingerprinting)): Even inside an outer TLS tunnel, an inner TLS handshake's ClientHello → ServerHello+Cert → Client Finished exchange leaves distinct size, burst, and turn-taking signatures.
- **Cross-layer RTT divergence** ([NDSS 2025](https://www.ndss-symposium.org/wp-content/uploads/2025-966-paper.pdf)): Transport ACKs measure the client-to-proxy round trip (`RTT_cp`), whereas proxied application replies include the proxy-to-target round trip (`RTT_cp + RTT_pt`). Direct single-hop connections keep both aligned; proxied connections pull them apart.
- **QUIC obfuscation shapes** ([Hysteria2 Gecko spec](https://www.hy2.io/docs/developers/Protocol/#gecko-obfuscation)): Gecko splits QUIC long-header packets into 2–8 randomly padded fragments wrapped in Salamander obfuscation; Salamander itself adds an 8-byte length-preserving random mask to each QUIC datagram.

## TCP Outer Analyzers

### `TcpShape` (Pre-Reassembly Early Packet Shape)

Observes the first 16 payload-bearing TCP packets via `TcpPacketAnalyzer`, preserving original segmentation while skipping exact sequence/length retransmissions:

- First-64-byte statistics (`first_popcount_milli`, `first_printable_per_mille`, `first_entropy_milli`, `first_random_like`).
- Signed packet lengths (`signed_lengths`), same-direction coalesced bursts (`signed_bursts`), and pre-reply packet/byte counts.
- `handshake_rtt_us` derived from SYN / SYN-ACK / ACK (handling 32-bit sequence wrap), `timed_bursts` split by `3 * RTT`, and 4-bucket size trigrams (`size_trigram`: 1–160, 161–600, 601–1210, 1211+ bytes).
- Microsecond inter-packet gaps (`gaps_us`, `last_gap_us`, `origin_first_span_us`, `first_reply_delay_us`).

Decoded streams (`feed_decoded`) lack raw TCP packet boundaries and do not run `TcpShape`.

### `TcpRtt` (Cross-Layer RTT Divergence)

Lazily inspects the first 256 payload-bearing TCP packets:

- **Transport RTT** (`tcp_rtt.transport_median_us`): Matches client data end sequences against exact reverse ACKs (excluding retransmissions), preferring the median over the most recent three directional turns.
- **Application RTT** (`tcp_rtt.application_estimate_us`): Cross-correlates recent bidirectional payload timestamps across 1–1000 ms (1 ms steps) using a Laplace kernel (scale = `transport_rtt / 4`, clamped to 1–20 ms).
- **Sustained metrics**: Whenever normalized correlation peaks at `>= 80` per mille, accumulates up to 64 rounds of diff/ratio medians into `tcp_rtt.sustained_diff_us` and `tcp_rtt.sustained_ratio_milli` to smooth out single-turn jitter.

Slow origin servers, heavy multiplexing, or proxies colocated with the destination can compress or perturb this signal, so rules usually pair `tcp_rtt.*` with `tls_behavior.*`.

### `TlsBehavior` (Outer TLS Record Behavior)

Operates post-reassembly directly on outer TLS record boundaries (immune to TCP segmentation). It estimates outer downstream and full handshake RTT (`outer_downstream_rtt_us`, `outer_tls_rtt_us`) from the cleartext handshake, then tracks three feature families in O(1) memory across the first 2048 application records:

1. **Early client split bursts**: Tracks the maximum number of medium-sized records (110–2000 B) inside small bursts (`< 14 KiB`) over the first 16 bursts (`max_client_burst_medium_records`, `client_split_bursts`). Standard TLS stacks emit a single record for writes under 16 KiB, while AnyTLS `padding_scheme` fragments initial writes into multiple medium records.
2. **First large reply and normalized delay**: Tracks client bytes before the first large server record (`>= 512 B`), tiny server control records (`<= 64 B`, `pre_large_server_tiny_records`), and first-reply latency normalized to outer handshake RTT (`first_large_delay_rtt_milli`).
3. **Full-flow sliding-window nested handshake turns**: Continuously watches for a medium client burst (220–4800 B) → certificate-sized server burst (1150–5200 B, `<= 3` records) → substantive client follow-up (`>= 64 B`, filtering out tiny HTTP/2 `WINDOW_UPDATE` frames) → subsequent server reply, pacing turns against outer RTT and incrementing `nested_handshake_turns` (and `control_framed_nested_turns` when paired with tiny control frames). Even when a proxy only pads the first `stop` packets and then reuses the connection for multiple inner TLS sessions, post-padding inner handshakes are still captured.

**`--reorder-bytes` tuning**: Because `TlsBehavior` stays active for up to 2048 application records, packet loss during a 16 KiB TLS record burst can easily exceed the default `16384`-byte reorder budget and abort normal flows. Pair `tls_behavior.*` rules with `--reorder-bytes 128k` (`rustgfw check` emits a reminder when it sees `tls_behavior.*`).

## UDP / QUIC Outer Analyzers

### `UdpShape` (Early 16-Datagram Shape)

Lazily observes the first 16 datagrams on a 5-tuple:

- First-datagram length and first-64-byte randomness stats, bidirectional length sequence, and microsecond gaps.
- QUIC header counts: `first_quic_initial_shape`, `quic_zero_rtt_shape_datagrams`, `quic_handshake_shape_datagrams`, `quic_coalesced_long_header_datagrams`.
- Short-header and CID correlation: `short_header_form_packets`, `short_header_fixed_bit_packets`, and `short_header_initial_cid_matches` (prefix matches against the reverse Initial source CID within the same 5-tuple).
- **Fragmented random first flight** (`fragmented_random_candidate`): At least 2 random-looking client datagrams before the first server reply, totaling `>= 1200 B` with varied lengths and no standard QUIC Initial header. Matches Hysteria2 Gecko's 2–8 fragment layout; combine with `udp_shape.origin_first_run <= 8` to avoid high-rate random UDP streams (such as 15+ packet VoIP bursts).
- **Equal-length random first flight**: Salamander's default first flight sends two equal-length random datagrams, matchable via `origin_first_run == 2 && first_len >= 1200 && first_len <= 1500 && origin_first_random_like_packets >= 1 && origin_first_varied_lengths == false && first_quic_initial_shape == false`.

### `UdpBehavior` (Post-Handshake Cross-Layer Behavior)

Lazily observes up to 2048 datagrams per UDP 5-tuple without requiring cleartext QUIC headers. It works identically on standard QUIC (Hysteria2 plain, TUIC v5), obfuscated wrappers (Salamander, Gecko), and post-migration pure 1-RTT 5-tuples.

The analyzer first estimates outer handshake RTT (`outer_downstream_rtt_us`, `outer_rtt_us`) from the opening round trip, with two QoS hardening mechanisms:
- While awaiting the first server reply, retransmitted QUIC Initials (or opaque retransmissions spaced by `>= 50 ms`) refresh the client timestamp so PTO timers do not inflate the handshake RTT.
- If handshake loss still inflates the outer RTT, once at least 3 post-handshake standalone ACK RTT samples accumulate and the handshake RTT exceeds their median by 2–3x, the internal baseline falls back to the post-handshake ACK median.
- Once standard QUIC enters 1-RTT, late or retransmitted outer Long Header packets are ignored.

After the handshake, three bounded-memory signals are tracked:

1. **Standalone QUIC ACK vs. proxy data gap**: When the client sends a substantive burst (`>= 96 B`, covering regular proxy traffic and encapsulated DNS/RPC datagrams) and before the next `>= 60 B` client request arrives, if the server sends a standalone small ACK (`<= 95 B`) followed at least `clamp(effective_down_rtt / 2, 8ms, 20ms)` later by substantive data (`>= 115 B`), `ack_before_data_turns` increments and `ack_rtt_median_us`, `data_rtt_median_us`, and `ack_data_gap_median_us` update.
   - A proxy's QUIC stack sends a standalone ACK within `RTT_cp` (or within +25 ms under RFC 9000 §13.2.1 delayed ACK), whereas actual data waits for the remote target (`RTT_pt`).
   - Capping the minimum gap threshold at `20 ms` keeps detection reliable on 120–200 ms transoceanic links even when `RTT_pt < RTT_cp / 2`.
2. **Burst-coalesced cross-layer Laplace RTT**: Computes Laplace cross-correlation across up to 256 post-handshake substantive directional bursts (client `>= 64 B` to include 75–85 B HTTP/3 GETs; server `>= 96 B` to exclude standalone ACKs; same-direction datagrams within an adaptive window coalesce into a single burst onset), outputting `sustained_rtt_diff_us` and `sustained_rtt_ratio_milli`. Coalescing bursts equally prevents multi-packet large responses from overpowering single-packet turns and creating `2x RTT` harmonic aliasing on long transoceanic flows.
3. **TLS-in-QUIC / QUIC-in-QUIC sliding-window nested handshake turns**: Skipping `< 100 B` standalone ACKs, scans a 10-entry burst ring buffer for ClientHello / inner-Initial-sized client bursts (220–4800 B, tolerating one intermediate `<= 450 B` outer NewSessionTicket/auth reply) → certificate-sized server bursts (1220–5800 B, `<= 6` datagrams) → substantive client follow-up (`>= 100 B`) → subsequent server burst, updating `nested_handshake_turns`, `slow_nested_handshake_turns`, and `first_nested_delay_rtt_milli`.

## Recommended Rule Combinations and Physical Boundaries

Across WAN, ISP UDP QoS (bufferbloat, policer drops, Gilbert-Elliott burst loss), 120–200 ms transoceanic paths, TUIC UDP-relay, and QUIC connection migration:

- **General WAN / QoS QUIC proxies (TLS-in-QUIC / QUIC-in-QUIC)**: Pair `udp_behavior.nested_handshake_turns >= 1` with timing separation (`ack_before_data_turns >= 2 && ack_data_gap_median_us >= 15000` or `sustained_rtt_diff_us >= 15000 && sustained_rtt_ratio_milli >= 2000`). Under harsh policers, retransmitted direct HTTP/3 POSTs interleaved with GET replies can occasionally trigger bare `nested_handshake_turns >= 2` within `1x` RTT, so production rules should include a timing clause.
- **Interactive pure UDP-relay without inner handshakes (TUIC / Hysteria2 DNS & RPC)**: Use the dual-timing rule `udp_behavior.ack_before_data_turns >= 4 && udp_behavior.ack_data_gap_median_us >= 15000 && udp_behavior.sustained_rtt_diff_us >= 12000 && udp_behavior.sustained_rtt_ratio_milli >= 1250`.
- **Physical boundaries**:
  1. Direct HTTP/3 firing back-to-back 1.4–2.6 KiB POSTs to a slow 60+ ms backend with 1.4–3.6 KiB responses and zero think time is structurally isomorphic to a multiplexed proxy.
  2. High-rate constant-interval UDP streams (such as 25 ms VoIP/gaming ticks where inter-packet spacing is shorter than `RTT_pt`) overwrite pending turns and alias cross-correlation, so outer timing alone cannot separate them.

## Timestamp Sources

`Packet.capture_time` distinguishes `kernel` (Linux NFQUEUE `NFQA_TIMESTAMP`), `receive` (receiver monotonic clock), and `none`. Mixed sources, missing timestamps, or backward jumps mark timing fields as `?` and exclude them from numeric comparisons.

## Reusing Analyzers on Decoded Streams

`Inspect::feed_decoded` and `Inspect::feed_http3` let callers that hold plaintext reuse every inner analyzer (HTTP/1, HTTP/2, HTTP/3, TLS, SOCKS, SSH, VLESS, sing-mux, Mux.Cool, etc.). Raw NFQUEUE and WinDivert paths never decrypt traffic and inspect outer protocols and behavior only.
