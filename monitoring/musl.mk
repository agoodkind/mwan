RUN_MUSL    := $(call run-in,builder-musl)
MUSL_TARGET := aarch64-unknown-linux-musl
MUSL_INTERP := /lib/ld-musl-aarch64.so.1
MUSL_BIN    := target/$(MUSL_TARGET)/release/$(BINARY)

.PHONY: build-musl lint-musl release-musl

build-musl:
	$(RUN_MUSL) cargo build --release --no-default-features --target $(MUSL_TARGET)
	$(RUN_MUSL) sh -c 'readelf -l $(MUSL_BIN) | grep -Fq "interpreter: $(MUSL_INTERP)"'

lint-musl:
	$(RUN_MUSL) cargo clippy --no-default-features --target $(MUSL_TARGET) $(CLIPPY_FLAGS)

release-musl: build-musl
	mkdir -p $(DIST)
	install -m 755 $(MUSL_BIN) $(DIST)/$(BINARY)-$(MUSL_TARGET)
