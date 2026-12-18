# syntax=docker/dockerfile:1
# LLM Shield image. Build: docker build -t llm-shield .
# Base images are pinned by digest (tag kept for readability). Refresh with Dependabot
# (docker ecosystem) or: curl the registry manifest digest for the tag.

# Optional local copy of the media inspection models (air-gapped builds, CI cache):
#   docker build --build-context shield-models=/path/to/models -t llm-shield .
# The directory holds the files under their registry names (`shield models verify --all` lists
# them) or the Whisper files in the Hugging Face layout (whisper-small/model.safetensors, ...).
# By default this stage is empty and the files are downloaded from their pinned URLs.
FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e AS empty
WORKDIR /empty
FROM scratch AS shield-models
COPY --from=empty /empty/ /

FROM rust:1.100-bookworm@sha256:e8e9a26557403bec5a37ba8b0c3f57ec0992f984ade7dee820071ab418a86b85 AS builder
WORKDIR /src
COPY . .
# cargo-auditable embeds the dependency list in the binary: the image SBOM (BuildKit) and
# scanners (`cargo audit bin`, Trivy, Syft) then see the Rust crates inside it.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    cargo install cargo-auditable --locked --version 0.7.8
# aws-lc-sys (the TLS provider's C library) needs only the image's C compiler;
# USE_SYSTEM=0: always the vendored, statically linked copy, never a system one.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    AWS_LC_SYS_USE_SYSTEM=0 cargo auditable build --release --locked -p shield \
    && install -D target/release/shield /out/shield
# Media inspection models: every image, audio clip and file is inspected inside Shield, and
# the kinds whose models are missing are refused. The binary fetches exactly the set the
# default settings need -- the OCR detector + the Korean and the Chinese/Japanese recognisers
# with their dictionaries (images, scanned pages; OCR languages korean, english, chinese,
# japanese; ~35 MB) and Whisper small + config + tokenizer (audio; ~970 MB): 8 files,
# ~1.0 GB -- and verifies size and SHA-256 of each (any mismatch fails the build). They are
# baked into the image so containers work out of the box. Other sources: the shield-models
# build context above, or --build-arg SHIELD_MODELS_MIRROR=https://... (an HTTPS mirror
# holding the files under their registry names). A deployment that sets
# inbound.media.inspect.audio.model: whisper-base or languages: [english] mounts its own
# models directory instead.
ARG SHIELD_MODELS_MIRROR=""
RUN --mount=type=bind,from=shield-models,target=/models-src \
    if [ -n "$(ls -A /models-src)" ]; then set -- --from /models-src; \
    elif [ -n "$SHIELD_MODELS_MIRROR" ]; then set -- --mirror "$SHIELD_MODELS_MIRROR"; fi \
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
# License and third-party notices (Adobe CMap data in the binary, the model files below).
COPY LICENSE NOTICE THIRD-PARTY-LICENSES.md /usr/share/doc/shield/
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
# The start period covers verifying and loading the media inspection models (~1 GB with
# whisper-small: about a second on a fast disk, longer on slow ones). Memory: ~1.5 GB
# resident with the default models (~1.3 GB with languages: [korean, english]; also the
# peak while they load), plus ~250 MB per concurrent image (at most ~410 MB) and
# 100-200 MB per audio inspection (at most ~290 MB): plan for ~3.2 GB under ordinary load
# and ~4.5 GB for the worst case.
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 \
    CMD ["shield", "--config", "/etc/shield/shield.yaml", "health"]
ENTRYPOINT ["shield"]
# First run: `docker run --rm -v shield-etc:/etc/shield -v shield-data:/var/lib/shield IMAGE init
#   --upstream http://host:11434 --out /etc/shield/shield.yaml --data-dir /var/lib/shield`
CMD ["--config", "/etc/shield/shield.yaml"]
