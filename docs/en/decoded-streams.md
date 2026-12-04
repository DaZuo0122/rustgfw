# Decoded HTTP/3 Stream Input

`rustgfw decoded-http3 -r <rules.json>` (alias `h3`) reads newline-delimited JSON events for decrypted HTTP/3 streams from stdin, runs the same expression rule graph and QPACK decoder as the packet engine, and writes per-stream verdicts as newline-delimited JSON to stdout (logs go to stderr). It works both for offline rule testing and as an IPC bridge from external QUIC decryption adapters.

## Input Event Format

One JSON object per line, supporting three event types:

```json
{"event":"data","scope":42,"stream_id":0,"origin":"192.0.2.1:12345","target":"198.51.100.2:443","reverse":false,"bytes":[1,3,0,0,209]}
{"event":"close_stream","scope":42,"stream_id":0}
{"event":"close_connection","scope":42}
```

- `scope`: Uniquely identifies a QUIC connection for the process lifetime; accepts a 64-bit JSON integer or a decimal string (full 128-bit range) and is always formatted as a decimal string in output.
- `stream_id`: QUIC stream ID; `reverse=false` for client-to-server, `true` for server-to-client.
- `origin` / `target`: Outer UDP endpoints. After connection migration, keep the same `scope` and update the current path endpoints: `source`/`destination` reflect the current path while the request stream's `origin`/`target` preserve its initial endpoints.
- `bytes`: Ordered plaintext byte slice (`0`–`255`) appended to that stream direction. QUIC decryption, reordering, deduplication, and ALPN verification are handled by the caller.

## Framing and QPACK Semantics

- Parses HTTP/3 frame lengths using QUIC variable-length integers; HEADERS blocks are capped at 64 KiB, while DATA and unknown extension frames are skipped incrementally across arbitrary chunk splits.
- Maintains one connection-level QPACK dynamic table per `scope`. When encoder stream updates unblock an earlier request header block, the verdict is emitted under the unblocked `stream_id`.
- Implements [RFC 9114 §4.1](https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1) informational `1xx` response handling: an `allow` on a `1xx` response does not finalize the stream (subsequent final responses are still evaluated), whereas `block` applies immediately. Trailer HEADERS after a final response do not overwrite existing request/response fields.
- If a server response arrives before client request headers, it is evaluated immediately on response fields and replayed in order with full request context once request headers decode.

## Output Format

```json
{"scope":"42","stream_id":0,"verdict":"drop_flow"}
```

Output lines are emitted only when headers decode and yield a verdict: `accept` allows the logical request stream and `drop_flow` blocks it. This mode touches no kernel firewalls or network sockets.
