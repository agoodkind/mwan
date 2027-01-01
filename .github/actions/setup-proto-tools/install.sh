#!/usr/bin/env bash
set -euo pipefail

go_bin="$(go env GOPATH)/bin"
echo "${go_bin}" >> "${GITHUB_PATH}"

if [[ ! -x "${go_bin}/buf" ]]; then
  go install "github.com/bufbuild/buf/cmd/buf@${BUF_VERSION}"
fi

if [[ ! -x "${go_bin}/protoc-gen-go" ]]; then
  go install "google.golang.org/protobuf/cmd/protoc-gen-go@${PROTOC_GEN_GO_VERSION}"
fi

if [[ ! -x "${go_bin}/protoc-gen-go-grpc" ]]; then
  go install "google.golang.org/grpc/cmd/protoc-gen-go-grpc@${PROTOC_GEN_GO_GRPC_VERSION}"
fi
