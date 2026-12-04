# Linux Kernel Policy and Offload Contract

The Linux backend receives packets via NFQUEUE. When `--nft <input|output|forward>` is passed, the process automatically manages a dedicated `nftables` `inet` table to offload static transport rules and dynamic TCP flow blocks directly into the kernel.

## Managed Queue Lifecycle

Typical invocation:

```bash
rustgfw nfqueue -q 100 --nft output --dns-name blocked.test
```

- Without `--nft`, the process runs in external-rules mode and expects the host firewall to steer desired traffic into the specified queue.
- With `--nft`, the process binds the NFQUEUE first, then atomically creates an exclusive table in a single `nft -f -` transaction (`create` rejects table name collisions). On `SIGINT`/`SIGTERM` or startup failure, the table is deleted automatically. After `SIGKILL` or an ungraceful crash, operators should remove the leftover table by name.
- Static ordered transport rules (`--rule`) compile straight into the kernel table: `drop` drops in kernel, `accept` terminates the static chain and queues for application inspection, `any` expands to TCP/UDP, and unmatched packets fall through to user space under the default policy.
- The 200 ms receive timeout is used solely to poll graceful-shutdown signals and does not affect packet decisions. `bypass_without_listener` and queue-full congestion handling are configured independently and disabled by default.

## Dynamic TCP Flow Offload

When an application analyzer or expression rule returns `DropFlow` on a TCP connection, the Linux backend supports two kernel offload modes (UDP blocks always execute per packet in user space):

### 1. Default Mode: `(ct zone, ct id)` Timeout Set

- On `DropFlow`, NFQUEUE drops the triggering packet while a background worker batches `(ct zone, ct id)` into the table's `blocked_ct` set ahead of static and queue rules, dropping subsequent bidirectional TCP packets in kernel.
- Set entries expire after 120 seconds and refresh after 115 seconds if the flow remains active; failed set writes retry at most once per second while user space continues blocking per packet.
- Initial SYN packets for blocked flows return to user space for fresh evaluation and revoke stale entries, preventing reused conntrack IDs from blocking new connections. RST packets delete the set entry and pass through.
- A dedicated thread listens to `ct event set destroy` to prune closed flows. If the event stream hits `ENOBUFS`, `NLMSG_OVERRUN`, or corrupted messages, the backend flushes `blocked_ct` immediately and disables ID offload, falling back to user-space blocking so stale IDs cannot misblock new flows.
- Without a valid conntrack ID, flow keys fall back to the unordered in/out interface pair plus packet mark and stay in user space.

### 2. `--ctmark` Mode: Conntrack Mark Dynamic Blocking

```bash
rustgfw nfqueue -q 100 --nft forward --ctmark 0x80000000 -r rules.json
```

- Requires `--nft` and takes an operator-reserved single-bit hex mask (used in both packet mark and conntrack mark; ensure no conflicting rules use the same bit in that network namespace).
- On `DropFlow`, NFQUEUE stamps the bit onto the packet's mark and accepts it into a subsequent nft hook that ORs it into the conntrack mark and drops the packet. Subsequent bidirectional TCP packets drop directly in kernel by conntrack mark; initial SYN and RST packets clear the bit and pass through.
- Avoids per-flow `nft` subprocess calls, 32-bit `nf_ct_get_id` pseudo-ID collisions, and directional zone set-key edge cases—recommended for high-concurrency production setups.

## Core Offload Abstraction

- `core::offload::Rule` represents static TCP/UDP protocol and port matches with `Drop`, `Inspect`, and `BypassInspection` actions.
- `NftPolicy::replace` deletes and recreates the table inside a single `nft -f -` transaction, avoiding an unprotected gap between policies.

References: [nftables Atomic Rule Replacement](https://wiki.nftables.org/wiki-nftables/index.php/Atomic_rule_replacement), [Linux `nf_conntrack_core.c`](https://github.com/torvalds/linux/blob/master/net/netfilter/nf_conntrack_core.c).
