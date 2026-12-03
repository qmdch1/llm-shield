# syntax=docker/dockerfile:1
# LLM Shield image. Build: docker build -t llm-shield .
# Base images are pinned by digest (tag kept for readability). Refresh with Dependabot
# (docker ecosystem) or: curl the registry manifest digest for the tag.
FROM rust:1.94-bookworm@sha256:6ae102bdbf528294bc79ad6e1fae682f6f7c2a6e6621506ba959f9685b308a55 AS builder
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p shield \
    && install -D target/release/shield /out/shield

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 shield \
    && useradd --system --uid 10001 --gid shield --no-create-home --shell /usr/sbin/nologin shield \
    && install -d -o shield -g shield -m 0700 /etc/shield /var/lib/shield
COPY --from=builder /out/shield /usr/local/bin/shield
USER shield
WORKDIR /var/lib/shield
VOLUME ["/etc/shield", "/var/lib/shield"]
EXPOSE 8443 9000
# NOTE: Shield has no /healthz endpoint and the image has no curl. This check only
# validates that the configuration loads (`--check`); it does NOT prove the listener
# is serving. Monitor liveness externally (TCP connect to 8443, or an authenticated
# request through Shield) and use `shield doctor --self-test` for an end-to-end test.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["shield", "--config", "/etc/shield/shield.yaml", "--check"]
ENTRYPOINT ["shield"]
# First run: `docker run --rm -v shield-etc:/etc/shield -v shield-data:/var/lib/shield IMAGE init
#   --upstream http://host:11434 --out /etc/shield/shield.yaml --data-dir /var/lib/shield`
CMD ["--config", "/etc/shield/shield.yaml"]
