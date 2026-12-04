# Multiplexed Protocols and Decoded Streams

Major proxy clients (Xray, sing-box, mihomo) each use their own multiplexing carriers. RustGFW provides cleartext analyzers matching each wire format directly, and exposes `feed_decoded` / `feed_http3` in the core for inspecting decrypted inner streams.

## Client Multiplexing Formats

| Client | Multiplexer | Wire Characteristics |
| --- | --- | --- |
| **xray-core** | [Mux.Cool](https://github.com/XTLS/Xray-docs-next/blob/main/docs/en/development/protocols/muxcool.md) / XHTTP `xmux` | Mux.Cool frames substreams on one reliable stream as `metadata length + optional data length` with session IDs (`New`/`Keep`/`End`); `xmux` pools HTTP/1.1, HTTP/2, and HTTP/3 connections |
| **sing-box** | [sing-mux](https://github.com/SagerNet/sing-mux/blob/main/protocol.go) | Supports `smux`, `yamux`, and `h2mux` (default). Sends a version + protocol selection header on open; v1 padding wraps the first 16 writes per direction with random padding; `h2mux` opens substreams via HTTP/2 `CONNECT localhost` |
| **mihomo** | `metacubex/sing-mux` | Shares the sing-mux header format and supports `smux`, `yamux`, and `h2mux` |

Internal mux target markers such as `v1.mux.cool` (Mux.Cool) and `sp.mux.sing-box.arpa` (sing-mux) live inside the proxy encryption layer and are not visible externally.

## Implemented Multiplexing Analyzers

- **Cleartext HTTP/2 (h2c)**: Parses the connection preface, HEADERS/CONTINUATION frames, and HPACK blocks, correlating interleaved requests and responses by `http2.stream_id`.
- **sing-mux (`h2mux` / `smux` / `yamux`)**: Parses the version and carrier header and strips v1 padding over the first 16 writes in each direction. `h2mux` reuses the HTTP/2 parser and extracts SOCKS-encoded substream targets from `CONNECT localhost` DATA frames; `smux` and `yamux` reassemble substream requests per `sing_mux.stream_id`, retaining targets after a half-close FIN for reverse matching and freeing state on bidirectional FIN or RST.
- **Xray Mux.Cool**: Parses `New`/`Keep`/`End` frame metadata to extract `mux_cool.session_id`, network type, host, and port, automatically restoring target context on subsequent reverse frames for the same session.

## Decoded Stream Entry Points

When these multiplexers run inside TLS, QUIC, VMess, or VLESS encryption, the passive per-packet path sees only the outer carrier. Callers holding decrypted plaintext can feed the core directly and reuse the full analyzer suite and rule graph:

- `Inspect::feed_decoded`: feeds ordered bidirectional decrypted byte streams keyed by `(FlowScope, stream_id)`, reusing HTTP/1, h2c, sing-mux, Mux.Cool, TLS, SOCKS, SSH, VLESS, and other TCP analyzers.
- `Inspect::feed_http3`: maintains a connection-level QPACK dynamic table per `FlowScope` and extracts HTTP/3 pseudo-headers and regular header names per `http3.stream_id` (see [Decoded HTTP/3 Stream Input](decoded-streams.md)).
