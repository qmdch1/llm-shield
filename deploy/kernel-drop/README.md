# Kernel drop (`auto_block.kernel_drop`)

Clients that attack repeatedly are blocked by Shield (HTTP 403) and, once they reach `after_level`, are also added to an nftables set so the kernel drops their packets before they reach Shield. Behaviour and the other `auto_block` keys: [docs/06-auto-block.md](../../docs/06-auto-block.md).

```yaml
auto_block:
  kernel_drop: { enabled: true, ipset: "shield_block", after_level: 3 }
```

## What goes into the sets

| Block | Kernel drop |
|---|---|
| IP block (`ip:<addr>`) or unauthenticated-IP block, level >= `after_level` | yes, element timeout = remaining block time |
| IP block without end (admin block until released) | yes, no timeout (removed on release) |
| IP block below `after_level` | no (Shield only) |
| API key, signed user, key-from-IP blocks | never: other users may share the IP (NAT) |
| Addresses in or overlapping `never_block_ip` / `trusted_proxies`, loopback, unspecified, multicast | never |
| Anything in `auto_block.mode: shadow` | never |

- IPv4-mapped IPv6 clients (`::ffff:a.b.c.d`) are written as IPv4.
- IPv6 clients are blocked per `/64` (Shield's aggregation prefix), so the IPv6 set holds `/64` networks. An IPv6 `/64` that contains a `never_block_ip` / `trusted_proxies` address is never dropped.
- Timeouts are capped at 23 days (older kernels reject longer ones); a longer timed block keeps being enforced by Shield itself after that.
- Release, revocation and expiry remove the element. Timed elements also expire on their own in the kernel, so a crashed or stopped Shield never leaves a timed block behind.
- On every start Shield flushes both sets and re-adds the blocks it has persisted, so the kernel always matches Shield's block list. Whether a block qualified is stored with it (`active_blocks.kernel_drop`, schema v3), so automatic IP blocks that qualified keep their kernel drop after a restart (blocks stored by an older version: manual ones keep it, automatic ones do not).
- Unauthenticated-IP blocks normally only affect requests without a key; in the kernel they drop the whole address. With the default `after_level: 3` only clients that kept attacking after two expired blocks get there. Do not lower `after_level` when many legitimate users share one public address (put that address in `never_block_ip`).

## Set names

`ipset` is either a set name (table `inet shield`) or `"<family> <table> <set>"` with family `inet`, `ip` or `ip6`. Names must match `[A-Za-z_][A-Za-z0-9_]{0,63}`; anything else refuses startup. Shield manages two sets:

| Set | Type | Flags |
|---|---|---|
| `<set>` | `ipv4_addr` | `timeout` |
| `<set>6` | `ipv6_addr` | `interval, timeout` |

With family `ip` only `<set>` is used, with `ip6` only `<set>6`.

## Install

1. Load the table, sets and drop rules (as root):

   ```sh
   nft -c -f deploy/kernel-drop/shield-block.nft   # syntax check
   nft -f deploy/kernel-drop/shield-block.nft
   ```

   Make it persistent (e.g. include it from `/etc/nftables.conf` and `systemctl enable nftables`). Interval sets with timeouts need a reasonably recent kernel (5.x or later recommended).

2. Give Shield `CAP_NET_ADMIN`. Shield runs `nft -f -` (commands on stdin, never through a shell; looked up in `/usr/sbin`, `/sbin`, `/usr/bin`, `/bin`, then in the absolute entries of `$PATH`; never in a relative entry) as the service user; `nft` needs `CAP_NET_ADMIN` and a netlink socket. In [deploy/systemd/shield.service](../systemd/shield.service) uncomment the three `kernel_drop` lines:

   ```ini
   CapabilityBoundingSet=CAP_NET_ADMIN
   AmbientCapabilities=CAP_NET_ADMIN
   RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
   ```

   This is not on by default: with it, the proxy process (which parses untrusted client traffic) may change the host's firewall and network configuration, so only enable it together with `kernel_drop`.

   Docker: `--cap-add NET_ADMIN --network host` (the container must share the host's network namespace for the sets to protect the host).

3. Check: `shield doctor` reports whether `nft` is found, the sets exist and the capability is present (run it as root, or it can only report missing permission).

## Inspect and flush

```sh
nft list set inet shield shield_block          # IPv4 elements and remaining timeouts
nft list set inet shield shield_block6         # IPv6 networks
nft list chain inet shield input               # drop counters
nft delete element inet shield shield_block '{ 192.0.2.7 }'   # unblock one address in the kernel
nft flush set inet shield shield_block         # empty (Shield re-adds active blocks on its next start)
nft delete table inet shield                   # remove everything
```

Removing an element by hand does not release the block in Shield; release it through the admin API (`POST /admin/blocks/{target}/release`) to clear it in both places.

## Failures

If `nft` is missing, lacks the capability, times out (5 s) or a set does not exist, Shield keeps blocking at the HTTP layer, logs the error with a hint (at most once a minute: `CAP_NET_ADMIN` missing, `AF_NETLINK` not in `RestrictAddressFamilies=`, table or set missing: load `shield-block.nft`; set full: nft reports it as "Too many open files in system" (ENFILE), raise the set's `size`) and raises one `system.degraded` event per failure streak (delivered to the alert targets). Changes are applied by one background task with a bounded queue; under a flood excess changes are dropped and counted, and a full re-sync follows.

## Tests

The commands run against real nftables in private network namespaces (set creation, IPv4/IPv6 elements with timeouts, upserts, removal, large re-syncs, deleted table, missing `CAP_NET_ADMIN`, restore after restart, dropped packets). Linux only, needs `nft`, `ip`, `ping` and util-linux:

```sh
SHIELD_REAL_NFT=1 cargo test -p shield-block --test kernel_real -- --ignored --nocapture --test-threads=1
```

CI runs them as root in the job `kernel-drop-linux`.

## Limits

- The drop rule lives in the `input` hook: it protects services on this host. Traffic forwarded to containers (Docker published ports without host networking) passes through `forward`; add a matching rule there if needed.
- When Shield sits behind a load balancer or reverse proxy (`trusted_proxies`), blocked client addresses come from `X-Forwarded-For` and never connect to this host directly; the kernel sets then have no effect (block at the load balancer instead).
