.DEFAULT_GOAL := help

BINARY       := mwan-monitoring
DIST         := dist
CLIPPY_FLAGS := --all-targets -- -D warnings

ifneq ($(shell uname -s),Linux)
include docker.mk
endif
include glibc.mk
include musl.mk

.PHONY: help build lint release

help:
	@echo "Targets:"
	@echo "  build          Build glibc release binary (default features)"
	@echo "  build-glibc    Build glibc release binary (default features)"
	@echo "  build-musl     Build dynamic musl release binary without grpc"
	@echo "  test           Run workspace tests with and without default features"
	@echo "  test-netns     Run privileged network namespace tests"
	@echo "  lint           Run rustfmt and clippy for glibc and musl"
	@echo "  lint-glibc     Run rustfmt check and glibc clippy"
	@echo "  lint-musl      Run musl clippy without default features"
	@echo "  fmt            Format all Rust sources"
	@echo "  release        Build glibc and musl release binaries into $(DIST)/"
	@echo "  release-glibc  Install glibc release binary into $(DIST)/"
	@echo "  release-musl   Install musl release binary into $(DIST)/"

build: build-glibc

lint: lint-glibc lint-musl

release: release-glibc release-musl
