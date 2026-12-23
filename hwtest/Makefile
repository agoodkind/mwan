BINARY := mwan-hwtest
CMD    := ./cmd/mwan-hwtest
VPKG   := goodkind.io/mwan/hwtest/internal/version

GO_BUILD_EXTRA_FLAGS := -trimpath -buildvcs=false
RELEASE_PLATFORMS    ?= darwin/arm64 linux/amd64 linux/arm64
GO_MK_MODULES        := go-build.mk go-release.mk

include bootstrap.mk

.DEFAULT_GOAL := help
