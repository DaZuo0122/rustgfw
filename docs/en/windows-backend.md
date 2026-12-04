# Windows Backend

On Windows, the CLI provides the `windivert` (alias `wd`) subcommand, reusing the exact same transport rules, protocol analyzers, and expression engine as Linux:

```powershell
rustgfw windivert --dll WinDivert.dll --layer network --policy accept -r rules.json
```

- `--layer network` (default): captures host-originated and host-destined traffic.
- `--layer forward`: captures traffic forwarded through the host.

## Capture and Reinjection

- Uses the WinDivert 2.2 DLL to receive, evaluate, and reinject packets while preserving the full 80-byte `WINDIVERT_ADDRESS` (direction, interface indices, and checksum flags). Dropped packets skip `Send`.
- Under `--policy accept`, the capture filter is `(not icmp and not icmpv6) or fragment`, letting normal ICMP/ICMPv6 take the native stack to avoid WinDivert reinjection failures on certain inbound ICMP packets while still feeding IP fragments into the engine. Under `--policy drop`, all protocols are captured.
- The user-space flow table keys by bidirectional 5-tuple to keep cross-packet state intact even when inbound and outbound interface indices differ.

## Static and Dynamic Offload

### Static Prefix Offload

- **Host mode (`network`)**: Compiles the leading contiguous `drop` prefix of static transport rules (stopping at the first `accept`) into WFP filters committed in a single transaction across IPv4/IPv6 `ALE_AUTH_CONNECT` and `ALE_AUTH_RECV_ACCEPT` layers, automatically torn down on session close. If WFP initialization fails, the backend falls back cleanly to per-packet WinDivert filtering.
- **Forward mode (`forward`)**: Because WFP's `IPFORWARD` layer lacks TCP/UDP port conditions and forwarded flows have no local ALE identity, the static `drop` prefix runs on a priority-1 WinDivert `DROP` handle while the priority-0 handle processes remaining traffic.

### Host Dynamic Flow Blocking (WFP + WinDivert FLOW)

In `network` mode, whenever `--http-host`, `--tls-sni`, `--dns-name`, or expression rules capable of `DropFlow` (TCP/UDP `block` or TCP `drop_packet`) are configured, the backend starts a WinDivert FLOW listener (`flow::FlowEvents`) before opening the network packet handle:

- FLOW events report each connection's endpoint ID, addresses, protocol, and PID. On `DropFlow`, a background worker installs a WFP block filter only when a 5-tuple maps to a unique endpoint ID, scoping the filter to the local IP's interface LUID from the unicast address table (ambiguous or missing LUIDs remain blocked per packet in WinDivert).
- Dynamic filters include `IS_REAUTHORIZE` so they only intercept reauthorization of existing connections without interfering with fresh connections. Filters expire after 5 minutes (swept every 30 seconds) and are revoked immediately upon endpoint deletion or overlapping endpoint IDs so lost FLOW delete events never leave stale blocks behind. If a flow stays active after revocation, WinDivert continues blocking it per packet.

## Current Validation Scope

Compilation, WinDivert reinjection and `DropFlow` handoff mocks, FLOW endpoint lifecycles, filter expiry, WFP condition builders, and interface LUID resolution all pass unit tests. Live deployment requires signed WinDivert 2.2 binaries and Administrator privileges; live driver packet capture and end-to-end WFP traffic validation remain pending on a driver-enabled Windows host.

References: [WinDivert 2.2 Documentation](https://reqrypt.org/windivert-doc.html), [WFP Filtering Conditions Reference](https://learn.microsoft.com/en-us/windows/win32/fwp/filtering-conditions-available-at-each-filtering-layer).
