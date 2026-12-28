# This Makefile configures go-makefile build and quality targets for the goodkind.io/mwan/packaging module.
BINARY            := wanconfigstack
CMD               := ./wanconfigstack
RELEASE_PLATFORMS ?= linux/amd64 linux/arm64
GO_MK_MODULES     := go-build.mk go-release.mk

include bootstrap.mk

.DEFAULT_GOAL := help
