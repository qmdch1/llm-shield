# Contributing

Thanks for helping. Shield is a security component, so changes are held to a few strict rules; the CI enforces most of them.

**Security problems are not reported here.** Detection bypasses, leaks, authentication bypasses and crashes caused by request input go through the Security tab: see [SECURITY.md](SECURITY.md). Do not open a pull request that shows a working bypass before the advisory is out.

## Issues

Use the forms: [Bug report, False positive or Feature request](https://github.com/qmdch1/llm-shield/issues/new/choose). Remove secrets, personal data and confidential prompts from anything you post.

## Building and testing

- Rust 1.94 or newer (MSRV 1.94; release binaries are built with it).
- The media inspection tests need the models. Fetch every registry file once (about 1.4 GB) and point the tests at it:

  ```sh
  cargo run -p shield -- models fetch --all --dir .cache/shield-media/models
  export SHIELD_MEDIA_MODELS="$PWD/.cache/shield-media/models"
  ```

  Without the models those tests print `SKIPPED` and pass; the CI sets `SHIELD_MEDIA_MODELS_REQUIRED=1`, where they fail instead.

Before you push, run what the CI runs:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo deny check          # licences, bans, advisories, sources (cargo install cargo-deny)
cargo audit               # RustSec advisories (cargo install cargo-audit)
cargo +1.94 check --workspace --all-targets --locked   # MSRV
python3 scripts/gen-third-party-licenses.py --check    # the shipped licence list matches Cargo.lock
python3 scripts/check-layering.py                      # which workspace crate may depend on which
```

When a change adds, removes or updates a dependency, regenerate the list (`python3 scripts/gen-third-party-licenses.py`) and commit it. CI fails when a crate or a licence differs from the list and only warns when versions alone differ, so that Dependabot updates pass; the release workflow requires the exact list.

`install.sh` changes also need `sh -n install.sh` and `shellcheck -s sh install.sh`.

## Rules for changes

- **No `unsafe`.** Crates declare `#![forbid(unsafe_code)]`, and the workspace lint table (`[workspace.lints]` in the root `Cargo.toml`, taken by every crate with `[lints] workspace = true`) forbids it in every target, tests and benches included.
- **TLS**: no crate names a rustls crypto provider; every TLS configuration and HTTP client takes it from `shield-tls` (`crypto_provider`, `install_crypto_provider`).
- **Dependencies**: pure Rust wherever a maintained pure-Rust crate exists. Three dependencies compile C, with a C compiler alone (no cmake, no system library): `ring` (TLS and signature primitives), the SQLite bundled by `libsqlite3-sys` (history database) and `mimalloc` (the binary's allocator). Nothing else may: `deny.toml` bans the OpenSSL, aws-lc, zlib and zstd bindings. A permissive licence (`deny.toml` lists the allowed ones; Symphonia's MPL-2.0 is the single narrow exception), from crates.io (no git dependencies). Say in the pull request why a new dependency is needed and what it pulls in.
- **Versions in one place.** Every dependency and its version, features included, is declared in `[workspace.dependencies]` of the root `Cargo.toml`; a crate's manifest names it as `name.workspace = true` (adding features or `optional = true` where it needs them) and never spells a version.
- **Fail closed.** Anything Shield cannot inspect is refused, never forwarded unchecked. A detector or parser error must not let a request through.
- **Bounded work.** Parsers and decoders that read client input need limits on size, depth, count and time, and a test with hostile input (truncated, oversized, nested, decompression bombs).
- **Tests** for every behaviour change, including a benign case for each new detection so false positives are caught.
- **Docs in the same change.** User-visible behaviour, configuration keys and error codes are documented in English in `README.md`, `docs/`, `config/shield.example.yaml` and, for install or operations changes, `AGENTS.md`. Licences of new dependencies or model files go into `NOTICE`.

Workspace layout and request flow: [docs/08-implementation.md](docs/08-implementation.md). Full configuration reference: [config/shield.example.yaml](config/shield.example.yaml).

## Licence

Shield is licensed under the [Apache License 2.0](LICENSE). By submitting a contribution you agree that it is licensed under the same terms (section 5 of the licence).
