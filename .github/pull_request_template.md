<!-- Security fixes for vulnerabilities that are not public yet: report them through the Security tab first (SECURITY.md), not in a pull request. -->

## What and why

## How it was tested

## Checklist

- [ ] `cargo fmt --all --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings` and `cargo test --workspace --locked` pass
- [ ] Tests cover the change (with a benign case for new detections)
- [ ] No `unsafe`; new dependencies are pure Rust, permissively licensed and pass `cargo deny check`
- [ ] Input Shield cannot inspect is still refused (fail closed)
- [ ] Docs, the example config and `NOTICE` are updated where needed
