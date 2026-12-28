.DEFAULT_GOAL := help

UNAME_S := $(shell uname -s)
MUSL_TARGET := aarch64-unknown-linux-musl

ifeq ($(UNAME_S),Linux)
RUN :=
RUN_NETNS :=
else
COMPOSE := docker compose -f compose.build.yaml
RUN := $(COMPOSE) run --build --rm builder
RUN_NETNS := $(COMPOSE) run --build --rm test-netns
endif

.PHONY: help build build-musl test test-netns lint fmt release

help:
	@echo "Targets:"
	@echo "  build       Build release binary (default features)"
	@echo "  build-musl  Build static musl release binary without grpc"
	@echo "  test        Run workspace tests with and without default features"
	@echo "  test-netns  Run privileged network namespace tests"
	@echo "  lint        Run rustfmt check and clippy with and without default features"
	@echo "  fmt         Format all Rust sources"
	@echo "  release     Build release and musl binaries into dist/"

build:
	$(RUN) cargo build --release

build-musl:
	$(RUN) cargo build --release --no-default-features --target $(MUSL_TARGET)

test:
	$(RUN) sh -ec 'cargo test --workspace && cargo test --no-default-features'

test-netns:
	$(RUN_NETNS) cargo test --workspace -- --ignored

lint:
	$(RUN) sh -ec 'cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings && cargo clippy --no-default-features --all-targets -- -D warnings'

fmt:
	$(RUN) cargo fmt --all

release: build build-musl
	mkdir -p dist
	install -m 755 target/release/mwan-monitoring dist/mwan-monitoring
	install -m 755 target/$(MUSL_TARGET)/release/mwan-monitoring dist/mwan-monitoring-$(MUSL_TARGET)
