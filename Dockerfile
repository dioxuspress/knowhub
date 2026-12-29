# syntax=docker/dockerfile:1.7
# Stage 1: Rust 2024 multi-crate builder with BuildKit Cargo cache mounts
FROM rust:1-bookworm AS builder

WORKDIR /src

RUN apt-get update \
  && apt-get install -y --no-install-recommends pkg-config cmake clang perl \
  && rm -rf /var/lib/apt/lists/*

COPY Cargo.toml Cargo.lock rustfmt.toml ./
COPY crates ./crates

RUN --mount=type=cache,target=/usr/local/cargo/registry \
  --mount=type=cache,target=/usr/local/cargo/git \
  --mount=type=cache,target=/src/target \
  cargo build --release --locked -p knowhub --bin knowhub \
  && cp /src/target/release/knowhub /usr/local/bin/knowhub

# Stage 2: Minimal non-root production runtime image with CA certs and tini PID 1
FROM debian:bookworm-slim AS runtime

RUN apt-get update \
  && apt-get install -y --no-install-recommends ca-certificates tini curl \
  && rm -rf /var/lib/apt/lists/* \
  && groupadd --gid 10001 knowhub \
  && useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin knowhub \
  && mkdir -p /app/data/search-index \
  && chown -R knowhub:knowhub /app

WORKDIR /app
COPY --from=builder /usr/local/bin/knowhub /usr/local/bin/knowhub

USER knowhub:knowhub

ENV KNOWHUB_ENV=prod \
  KNOWHUB_BIND=0.0.0.0:8081 \
  KNOWHUB_SEARCH_INDEX_DIR=/app/data/search-index

EXPOSE 8080 8081

ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["/usr/local/bin/knowhub"]
