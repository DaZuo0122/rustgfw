# QUIC Connection Migration and Rule State

QUIC decouples connection identity from the UDP 5-tuple: NAT rebinding or active migration changes the client's IP and port, while endpoints route packets back to the connection via Connection IDs (CIDs). Because replacement CIDs arrive inside encrypted `NEW_CONNECTION_ID` frames and short headers omit the CID length field, a passive on-path observer cannot reliably bind two distinct 5-tuples to one connection or observe encrypted `PATH_CHALLENGE` / `PATH_RESPONSE` validation.

Schemes such as [QUICstep](https://arxiv.org/html/2304.01073) go further by tunneling long-header handshakes and sending 1-RTT short headers directly. To an on-path NFQUEUE observer, the direct 5-tuple begins immediately with pure 1-RTT short headers and never sees a QUIC Initial.

## Engine Strategy

### 1. Per-Packet Path: Strict 5-Tuple Isolation + Independent Post-Migration Detection

- **State isolation**: Flow state is strictly keyed by `(FlowScope, UDP 5-tuple)`. Every new 5-tuple starts clean and never inherits prior `allow`, `block`, or `quic.*` handshake fields solely from visible CIDs. UDP blocking runs per packet in user space, so kernel offload never carries stale verdicts across 5-tuples.
- **Independent post-migration behavior**: Even without `quic.*` Initial metadata, `UdpBehavior` operates independently on pure 1-RTT flows. Whether triggered by NAT port rebinding, Wi-Fi-to-cellular IP+port migration, or a QUICstep-style hidden handshake, `UdpBehavior` re-estimates the new path's RTT from its first bidirectional exchange and extracts standalone ACK-to-data gaps, cross-layer RTT divergence, and nested handshake turns without cross-5-tuple CID linking.
- **Early auxiliary shapes**: `udp_shape.short_header_form_packets`, `short_header_fixed_bit_packets`, and same-5-tuple `short_header_initial_cid_matches` track short-header counts, while `quic.disable_active_migration` and `quic.active_connection_id_limit` record the migration capabilities advertised in the Initial.

### 2. Decoded Stream Path: Connection-Scoped `FlowScope` Continuity

For adapters that hold decrypted streams and authenticated connection identities (`Inspect::feed_http3` / `rustgfw decoded-http3`):

- Migrated traffic continues using the same connection `FlowScope` and QUIC stream ID while updating `origin` and `target` to the current path endpoints on each chunk.
- `source` and `destination` in rules reflect the active path, while a request stream's `origin` and `target` preserve the endpoints seen when that stream first arrived (even if HEADERS were blocked on QPACK until after migration).
- HTTP/3 request context, the connection QPACK dynamic table, and per-stream verdicts carry seamlessly across the migration.

## Future Extension

If a trusted QUIC decoder later supplies authenticated connection lifecycle events, it can notify the core of stable connection IDs, active path changes, and CID rotations, letting platform backends synchronize path policy explicitly.

References: [RFC 9000 §5.1, §9](https://www.rfc-editor.org/rfc/rfc9000.html), [RFC 9287](https://www.rfc-editor.org/rfc/rfc9287.html), [QUICstep](https://arxiv.org/html/2304.01073).
