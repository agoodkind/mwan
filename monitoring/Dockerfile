FROM rust:1-bookworm AS base

RUN rustup toolchain install 1.101.0 --profile minimal --component rustfmt,clippy \
    && rustup default 1.101.0

RUN apt-get update && apt-get install -y --no-install-recommends \
    binutils \
    file \
    lld \
    pkg-config \
    && (apt-get install -y --no-install-recommends sccache || true) \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src/monitoring

FROM base AS glibc

RUN apt-get update && apt-get install -y --no-install-recommends \
    iproute2 \
    librrd-dev \
    librrd8 \
    protobuf-compiler \
    && rm -rf /var/lib/apt/lists/*

FROM base AS musl

RUN apt-get update && apt-get install -y --no-install-recommends \
    musl-dev \
    musl-tools \
    && rm -rf /var/lib/apt/lists/*

RUN rustup target add aarch64-unknown-linux-musl \
    && ln -sf "$(rustc --print sysroot)/lib/rustlib/aarch64-unknown-linux-musl/lib/self-contained/libunwind.a" /usr/lib/aarch64-linux-musl/libgcc_s.a
