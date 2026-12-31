# This Makefile configures go-makefile build and quality targets for the goodkind.io/mwan/packaging module.
BINARY            := wanconfigstack
CMD               := ./wanconfigstack
RELEASE_PLATFORMS ?= linux/amd64 linux/arm64
GO_MK_MODULES     := go-build.mk go-release.mk
OVS_DOCA_OUT      ?= dist/ovs-doca

include bootstrap.mk

.DEFAULT_GOAL := help

.PHONY: ovs-doca-debs verify-ovs-patches
ovs-doca-debs: ## Build patched doca-openvswitch arm64 Debian packages in Docker
	docker buildx build --platform linux/arm64 --target artifacts --output type=local,dest=$(OVS_DOCA_OUT) -f Dockerfile.ovs-doca ..

verify-ovs-patches: ## Verify OVS-DOCA manifest, Dockerfiles, and clean patch application
	go run ./cmd/ovspatch verify-upstream \
		-manifest ../patches/manifest.json \
		-source doca-openvswitch \
		-dockerfile ../daemon/Dockerfile \
		-dockerfile Dockerfile.ovs-doca
