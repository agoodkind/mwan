BINARY := mwan-cli
CMD    := ./cmd/mwan-cli
VPKG   := goodkind.io/mwan/cli/internal/version

GO_BUILD_EXTRA_FLAGS := -trimpath -buildvcs=false
RELEASE_PLATFORMS    ?= darwin/arm64 linux/amd64 linux/arm64
GO_MK_MODULES        := go-build.mk go-release.mk
GO_MK_WORKSPACE_USE  := . ../proto

include bootstrap.mk

.DEFAULT_GOAL := help
