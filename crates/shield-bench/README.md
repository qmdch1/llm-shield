# shield-bench

End-to-end load test: a mock OpenAI-compatible upstream and an in-process
Shield (full inbound inspection, policy, response DLP, history) in front of
it. Each scenario is measured against the upstream directly (`direct`), then
through Shield (`shield`); the report is a markdown table plus the overhead.

```sh
cargo build --release --locked -p shield-bench --features shield-bench/mimalloc
B=target/release/shield-bench

# Short prompts, streaming, blocked attacks (all three: --scenario all)
$B --scenario chat   --concurrency 16 --duration 8 --warmup 2
$B --scenario stream --concurrency 16 --duration 8 --warmup 2
$B --scenario attack --concurrency 16 --duration 8 --warmup 2

# One long conversation re-sent as a whole (bytes of text, messages)
$B --scenario context --context-bytes 131072 --context-turns 40 --concurrency 16 --duration 8 --warmup 2

# Growing conversations: every client keeps a session and re-sends all
# earlier turns plus one new one; a new session after --session-turns.
# A/B of the inspection result cache (inbound.inspect_cache_mb):
$B --scenario conversation --turn-bytes 2048 --session-turns 20 --inspect-cache-mb 64 --concurrency 16 --duration 8 --warmup 2
$B --scenario conversation --turn-bytes 2048 --session-turns 20 --inspect-cache-mb 0  --concurrency 16 --duration 8 --warmup 2
```

`--inspect-cache-mb` sets `inbound.inspect_cache_mb` of the Shield under
test for every scenario (default 64, the shipped default; 0 = off). The
cache counters (hits, misses, stores, evictions, bytes in use) are printed
after the run.

`--inspect-concurrency` sets `inbound.inspect_concurrency` (default 0: one
request per detection thread is inspected at a time, the shipped default).
With more clients than slots (`--concurrency` above the number of CPUs) the
further requests wait for a slot, so latency then includes that wait.

Numbers on a shared machine are noisy: run the two sides of an A/B back to
back several times and compare medians.

For a profile of the inspection work alone (no HTTP), see
`crates/shield-detect/examples/inspect_profile.rs`.
