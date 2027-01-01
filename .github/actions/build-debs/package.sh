#!/usr/bin/env bash
set -euo pipefail

out_dir="dist/debs-${DEB_ARCH}"
mkdir -p "${out_dir}"
ln -sfn ../cli/dist dist/cli
ln -sfn ../daemon/dist dist/daemon

go run github.com/goreleaser/nfpm/v2/cmd/nfpm@v2.49.0 package --config packaging/mwan-cli.nfpm.yaml --packager deb --target "${out_dir}"
go run github.com/goreleaser/nfpm/v2/cmd/nfpm@v2.49.0 package --config packaging/mwan-daemon.nfpm.yaml --packager deb --target "${out_dir}"
go run github.com/goreleaser/nfpm/v2/cmd/nfpm@v2.49.0 package --config packaging/mwan-monitoring.nfpm.yaml --packager deb --target "${out_dir}"
cp "daemon/dist/stack-debs/"*"_${DEB_ARCH}.deb" "${out_dir}/"
