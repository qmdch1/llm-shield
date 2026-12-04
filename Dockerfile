# syntax=docker/dockerfile:1
# LLM Shield image. Build: docker build -t llm-shield .
# Base images are pinned by digest (tag kept for readability). Refresh with Dependabot
# (docker ecosystem) or: curl the registry manifest digest for the tag.
FROM rust:1.100-bookworm@sha256:49b7b30d7c9511319995d1d5f6ad7a1859588064d6d8cb67dac487c548d71d86 AS builder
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
# Liveness: `shield health` GETs /healthz on the API listener derived from the config
# (no auth, no upstream call, no event; the image has no curl). It proves the listener
# is serving, not that the model answers: use `shield doctor --self-test` for that.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["shield", "--config", "/etc/shield/shield.yaml", "health"]
ENTRYPOINT ["shield"]
# First run: `docker run --rm -v shield-etc:/etc/shield -v shield-data:/var/lib/shield IMAGE init
#   --upstream http://host:11434 --out /etc/shield/shield.yaml --data-dir /var/lib/shield`
CMD ["--config", "/etc/shield/shield.yaml"]
