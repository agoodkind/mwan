FROM rust:1-bookworm

RUN apt-get update && apt-get install -y --no-install-recommends \
    file \
    iproute2 \
    librrd-dev \
    librrd8 \
    musl-tools \
    pkg-config \
    protobuf-compiler \
    && rm -rf /var/lib/apt/lists/*

RUN rustup target add aarch64-unknown-linux-musl \
    && rustup component add rustfmt clippy

WORKDIR /src/monitoring
