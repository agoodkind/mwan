RUN_GLIBC := $(call run-in,builder)
RUN_NETNS := $(call run-in,test-netns)

.PHONY: build-glibc test test-netns lint-glibc fmt release-glibc

build-glibc:
	$(RUN_GLIBC) cargo build --release

test:
	$(RUN_GLIBC) cargo test --workspace
	$(RUN_GLIBC) cargo test --no-default-features

test-netns:
	$(RUN_NETNS) cargo test --workspace -- --ignored

lint-glibc:
	$(RUN_GLIBC) cargo fmt --all -- --check
	$(RUN_GLIBC) cargo clippy --workspace $(CLIPPY_FLAGS)
	$(RUN_GLIBC) cargo clippy --no-default-features $(CLIPPY_FLAGS)

fmt:
	$(RUN_GLIBC) cargo fmt --all

release-glibc: build-glibc
	mkdir -p $(DIST)
	install -m 755 target/release/$(BINARY) $(DIST)/$(BINARY)
