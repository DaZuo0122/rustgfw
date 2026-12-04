# Protocol Coverage

The table below summarizes what the passive per-packet engine (with no proxy keys and no TLS/QUIC application keys) extracts and detects across mainstream protocols and proxy transports. The protocol checklist is cross-referenced against Xray, sing-box, and mihomo.

| Protocol / Transport | Extracted Fields and Signals | Current Status |
| --- | --- | --- |
| HTTP/1 proxy, `Upgrade` (WebSocket / HTTPUpgrade) | Request line, Host, authority, CONNECT target, status code, `Upgrade` offer and 101 selection | Full cleartext HTTP/1 parsing including pipelining and chunked bodies; when wrapped in TLS, only outer TLS is visible |
| Cleartext HTTP/2 (h2c), sing-mux (`h2mux`/`smux`/`yamux`), Xray Mux.Cool | Stream/session ID, pseudo-headers, substream network/host/port, v1 padding stripping | Full cleartext parsing; encrypted variants can be inspected via `feed_decoded` |
| DNS (UDP/TCP 53), SSH, SOCKS4/4a/5 | DNS queries and A/AAAA/CNAME answers, SSH software banner, SOCKS target and auth method | Full parsing with TCP reassembly and CIDR matching |
| WireGuard, OpenVPN (TCP/UDP) | WireGuard packet types and bidirectional sender/receiver index correlation; OpenVPN bidirectional hard-reset handshake, UDP opcode, packet counts | Structural and stateful correlation supported on any port |
| Cleartext VLESS (no TLS/REALITY/native encryption) | v0 request header command (TCP/UDP/Mux/Rvs), target host and port (UUID is never logged) | Cleartext structural parsing supported |
| TLS-wrapped proxies: Trojan, AnyTLS, VLESS/VMess over TLS, REALITY, ShadowTLS, Naive, gRPC/WS/XHTTP over TLS | 1. Cleartext TLS ClientHello/ServerHello (SNI, ALPN, versions, ciphers, extensions, ECH flag)<br>2. Trojan length-sequence tree (`trojan.*`)<br>3. `TlsBehavior`: outer handshake RTT, early medium-record split bursts, normalized first-large-reply delay, full-flow sliding-window nested handshake turns<br>4. `TcpRtt`: ACK transport RTT vs. cross-layer Laplace application RTT sustained diff and ratio | **AnyTLS** (including tunable padding schemes and connection reuse) and **Trojan** are reliably detected across WAN, random packet loss, and high-RTT transoceanic paths via `tls_behavior.*` + `tcp_rtt.*`; transports whose outer TLS handshake mirrors regular HTTPS rely on post-handshake behavior and timing combinations |
| QUIC-wrapped proxies: Hysteria2 (plain / Salamander / Gecko), TUIC v5 (TCP and `native`/`quic`/`udp_over_stream` UDP-relay) | 1. Standard v1/v2 Client/Server Initial (SNI, ALPN, transport parameters, DATAGRAM max size, Retry integrity)<br>2. `UdpShape`: first-16-datagram shape, fragmented random first-flight candidate (Gecko), short-header and Initial CID prefix matching<br>3. `UdpBehavior`: outer handshake RTT (with Initial retransmit refresh and PTO outlier fallback), standalone QUIC ACK vs. proxy data gap, burst-coalesced cross-layer Laplace RTT, TLS-in-QUIC / QUIC-in-QUIC sliding-window nested handshake turns | **Hysteria2** (plain BBR/Brutal, Salamander, Gecko) and **TUIC v5** (TCP proxy plus interactive HTTP/3, DNS, and RPC UDP-relay) are covered across ISP UDP QoS, 120–200 ms transoceanic links, and post-migration pure 1-RTT 5-tuples; high-rate constant-interval VoIP flows hit a physical aliasing boundary |
| Other QUIC proxies: MASQUE, ShadowQUIC, TrustTunnel H3, XHTTP H3 | Same QUIC Initial, `UdpShape`, and `UdpBehavior` outer signals | Generic outer signals are in place; implementation-specific capture calibration is pending |
| Fully encrypted / random-looking traffic: Shadowsocks AEAD/2022, native VMess, VLESS Encryption, Mieru, AmneziaWG | `fet.*` first-packet byte statistics and exemptions; `tcp_shape.*` / `udp_shape.*` length sequences, inter-packet gaps, bursts, and size trigrams | Generic statistical and packet-shape candidates; no deterministic wire signature without keys |
| OpenConnect (TLS / DTLS) | TLS handshake and cleartext DTLS 1.2/1.3 ClientHello / HelloVerifyRequest / ServerHello (with fragment reassembly and cookie exchange) | Outer TLS/DTLS carrier inspection supported |

## Two-Layer Field Model

Rule fields are split cleanly into two layers:

1. **Protocol facts**: Fields parsed deterministically from cleartext headers or public handshake keys (`tls.sni`, `quic.alpn`, `http.host`, `dns.answer_ipv4`).
2. **Outer behavioral and statistical signals**: Packet sizes, burst structure, direction shifts, and cross-layer timing metrics (`fet.*`, `trojan.*`, `tcp_rtt.*`, `tls_behavior.*`, `udp_behavior.*`). These expose generic observables that rule files can combine and tune against local background traffic.

## Active Probing

The engine focuses purely on passive inspection and does not perform active probing against REALITY or Shadowsocks servers. REALITY transparently forwards unauthenticated probes to its masquerade target, and active probing requires authorized lab setups and direct baselines outside the default engine path.
