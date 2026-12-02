# syntax=docker/dockerfile:1
# LLM Shield image. Build: docker build -t llm-shield .
FROM rust:1.94-bookworm AS builder
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p shield \
    && install -D target/release/shield /out/shield

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 shield \
    && useradd --system --uid 10001 --gid shield --no-create-home --shell /usr/sbin/nologin shield \
    && install -d -o shield -g shield -m 0700 /etc/shield /var/lib/shield
COPY --from=builder /out/shield /usr/local/bin/shield
USER shield
WORKDIR /var/lib/shield
VOLUME ["/etc/shield", "/var/lib/shield"]
EXPOSE 8443 9000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["shield", "--config", "/etc/shield/shield.yaml", "--check"]
ENTRYPOINT ["shield"]
# First run: `docker run --rm -v shield-etc:/etc/shield -v shield-data:/var/lib/shield IMAGE init
#   --upstream http://host:11434 --out /etc/shield/shield.yaml --data-dir /var/lib/shield`
CMD ["--config", "/etc/shield/shield.yaml"]
