# syntax=docker/dockerfile:1
# LLM Shield image. Build: docker build -t llm-shield .
# Base images are pinned by digest (tag kept for readability). Refresh with Dependabot
# (docker ecosystem) or: curl the registry manifest digest for the tag.
FROM rust:1.99-bookworm@sha256:e6f2cff35d0f309acf8433b4f05878ed77092602c5065cc81801177da0bb3a9c AS builder
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p shield \
    && install -D target/release/shield /out/shield
# Media inspection models (OCR): every image, audio clip and file is inspected inside Shield,
# and without the models media are refused. The binary downloads the pinned files and verifies
# size and SHA-256 of each (any mismatch fails the build); they are baked into the image so
# containers work out of the box. Air-gapped builds: --build-arg SHIELD_MODELS_MIRROR=https://...
# (an HTTPS mirror holding the files under their registry names).
ARG SHIELD_MODELS_MIRROR=""
RUN if [ -n "$SHIELD_MODELS_MIRROR" ]; then set -- --mirror "$SHIELD_MODELS_MIRROR"; fi \
    && /out/shield models fetch --dir /out/models "$@" \
    && /out/shield models verify --dir /out/models

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 shield \
    && useradd --system --uid 10001 --gid shield --no-create-home --shell /usr/sbin/nologin shield \
    && install -d -o shield -g shield -m 0700 /etc/shield /var/lib/shield
COPY --from=builder /out/shield /usr/local/bin/shield
# Read-only, root-owned models outside the data volume (updated with the image); the proxy
# finds them through SHIELD_MODELS_DIR unless inbound.media.inspect.models_dir says otherwise.
COPY --from=builder /out/models/ /usr/share/shield/models/
ENV SHIELD_MODELS_DIR=/usr/share/shield/models
USER shield
WORKDIR /var/lib/shield
VOLUME ["/etc/shield", "/var/lib/shield"]
EXPOSE 8443
# Liveness: `shield health` GETs /healthz on the API listener derived from the config
# (no auth, no upstream call, no event; the image has no curl). It proves the listener
# is serving, not that the model answers: use `shield doctor --self-test` for that.
# The start period covers loading and warming up the media inspection models.
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD ["shield", "--config", "/etc/shield/shield.yaml", "health"]
ENTRYPOINT ["shield"]
# First run: `docker run --rm -v shield-etc:/etc/shield -v shield-data:/var/lib/shield IMAGE init
#   --upstream http://host:11434 --out /etc/shield/shield.yaml --data-dir /var/lib/shield`
CMD ["--config", "/etc/shield/shield.yaml"]
