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

The file [shield-block.nft](shield-block.nft) is installed by the rpm and the deb as `/usr/share/llm-shield/kernel-drop/shield-block.nft`; the offline bundle has it in `kernel-drop/`. With the bundle or this repository, copy it to a root-owned place first, for example `install -D -m 644 kernel-drop/shield-block.nft /usr/local/share/llm-shield/kernel-drop/shield-block.nft`, and use that path below. `FILE` stands for the path.

1. Install nftables (`dnf install nftables`, `apt install nftables`) and check the file (as root): `nft -c -f FILE`. Interval sets with timeouts need a reasonably recent kernel (5.x or later recommended).

2. Add a drop-in (as root, `systemctl edit shield`, or the file `/etc/systemd/system/shield.service.d/kernel-drop.conf`, then `systemctl daemon-reload`). A drop-in survives package upgrades; the packaged unit itself is replaced by each one.

   ```ini
   [Service]
   # Loads the table before every start, as root ("+"): only this table is
   # touched, so it works with firewalld, ufw or no firewall at all.
   ExecStartPre=+/usr/sbin/nft -f FILE
   CapabilityBoundingSet=CAP_NET_ADMIN
   AmbientCapabilities=CAP_NET_ADMIN
   RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
   ```

   Shield runs `nft -f -` (commands on stdin, never through a shell; looked up in `/usr/sbin`, `/sbin`, `/usr/bin`, `/bin`, then in the absolute entries of `$PATH`; never in a relative entry) as the service user; `nft` needs `CAP_NET_ADMIN` and a netlink socket, which the last three lines grant (the same lines are commented out in [deploy/systemd/shield.service](../systemd/shield.service)). This is not on by default: with it, the proxy process (which parses untrusted client traffic) may change the host's firewall and network configuration, so only enable it together with `kernel_drop`.

   Instead of the `ExecStartPre=` line, the distribution's nftables service can load the table at boot (it starts before the network, so before Shield):

   - RHEL / Rocky Linux: copy the file to `/etc/nftables/shield-block.nft`, add `include "/etc/nftables/shield-block.nft"` to `/etc/sysconfig/nftables.conf` and `systemctl enable --now nftables`.
   - Debian / Ubuntu: the shipped `/etc/nftables.conf` begins with `flush ruleset`, so every start of the service also removes rules that other software loaded (Docker, firewalld): prefer the drop-in there.

   On RHEL, Debian and Ubuntu `systemctl stop nftables` and `restart` flush the whole ruleset (`ExecStop=nft flush ruleset`), the Shield table included: restart Shield afterwards (`systemctl restart shield`), which loads and re-fills it.

   Docker: `--cap-add NET_ADMIN --network host` (the container must share the host's network namespace for the sets to protect the host), and load the file on the host.

3. Enable it in the configuration (`auto_block.kernel_drop`, above), then `shield setup --restart` (or `systemctl restart shield`; `kernel_drop` is not applied by a reload).

4. Check: `shield doctor` reports whether `nft` is found, the sets exist and the capability is present (run it as root, or it can only report missing permission). After a block of an address (`shield block <ip> --reason "..."` blocks it until released) `nft list set inet shield shield_block` lists it.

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

The installation above was also followed with the packages on a real Linux kernel (OrbStack machines, which are system containers on the kernel of a Linux VM: arm64 Rocky Linux 8 with systemd 239 and Rocky Linux 9, x86_64 Ubuntu 24.04, whose user space runs through Rosetta on an arm64 kernel): a client blocked by `shield block` has its packets dropped while other clients are served, `shield unblock` removes the element, the block and its kernel drop come back after the machine is restarted (the table loaded by the drop-in, and on Rocky Linux 9 by the nftables service), and with firewalld active, across `firewall-cmd --reload`.

## Limits

- The drop rule lives in the `input` hook: it protects services on this host. Traffic forwarded to containers (Docker published ports without host networking) passes through `forward`; add a matching rule there if needed.
- When Shield sits behind a load balancer or reverse proxy (`trusted_proxies`), blocked client addresses come from `X-Forwarded-For` and never connect to this host directly; the kernel sets then have no effect (block at the load balancer instead).
