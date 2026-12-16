# syntax=docker/dockerfile:1
#
# Multi-stage image for the NREA CLI.
# Build context is limited by .dockerignore to Cargo.toml, Cargo.lock, and crates/.
# Status: NOT BUILT / NOT TESTED locally (Docker was unavailable in the validation
# environment); see docs/ci-integration.md.

FROM rust:1-bookworm AS builder

WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates

# Cargo resolves the workspace crates from the copied sources; this step needs
# the same registry access as any local `cargo build --release --locked`.
RUN cargo build --release --locked -p nrea-cli

FROM debian:bookworm-slim AS runtime

RUN groupadd --system --gid 10001 nrea \
    && useradd --system --uid 10001 --gid nrea --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin nrea

COPY --from=builder /build/target/release/nrea /usr/local/bin/nrea

USER 10001:10001
WORKDIR /workspace

ENTRYPOINT ["nrea"]
CMD ["--help"]
