# syntax=docker/dockerfile:1
FROM golang:1.27.5-trixie AS go-toolchain

FROM go-toolchain AS base
ARG LIBYANG_COMMIT
ARG SYSREPO_COMMIT
ARG LIBYANG_CMAKE_FLAGS="-DCMAKE_DISABLE_FIND_PACKAGE_XXHash=ON"
ARG SYSREPO_CMAKE_FLAGS="-DREPO_PATH=/etc/sysrepo -DSR_HAVE_DLOPEN=OFF -DSYSREPO_UMASK=007 -DSYSREPO_GROUP=sysrepo -DNACM_SRMON_DATA_PERM=660 -DENABLE_EXAMPLES=OFF -DENABLE_SYSREPOCTL=OFF -DENABLE_SYSREPOCFG=OFF -DENABLE_SYSREPO_PLUGIND=OFF"

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        build-essential cmake pkg-config git libpcre2-dev nftables util-linux iputils-ping \
        curl jq clang llvm libbpf-dev \
    && rm -rf /var/lib/apt/lists/*

RUN test -n "${LIBYANG_COMMIT}" \
    && mkdir -p /usr/local/src/libyang \
    && curl --fail --silent --show-error --location \
        "https://codeload.github.com/CESNET/libyang/tar.gz/${LIBYANG_COMMIT}" \
        -o /tmp/libyang.tar.gz \
    && tar -xzf /tmp/libyang.tar.gz -C /usr/local/src/libyang --strip-components=1 \
    && rm -f /tmp/libyang.tar.gz \
    && cmake -S /usr/local/src/libyang -B /usr/local/src/libyang/build \
        -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/usr/local \
        ${LIBYANG_CMAKE_FLAGS} -DENABLE_TOOLS=ON -DBUILD_TESTING=OFF \
    && cmake --build /usr/local/src/libyang/build --parallel \
    && cmake --install /usr/local/src/libyang/build \
    && ldconfig

RUN test -n "${SYSREPO_COMMIT}" \
    && mkdir -p /usr/local/src/sysrepo \
    && curl --fail --silent --show-error --location \
        "https://codeload.github.com/sysrepo/sysrepo/tar.gz/${SYSREPO_COMMIT}" \
        -o /tmp/sysrepo.tar.gz \
    && tar -xzf /tmp/sysrepo.tar.gz -C /usr/local/src/sysrepo --strip-components=1 \
    && rm -f /tmp/sysrepo.tar.gz \
    && cmake -S /usr/local/src/sysrepo -B /usr/local/src/sysrepo/build \
        -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/usr/local \
        ${SYSREPO_CMAKE_FLAGS} -DBUILD_TESTING=OFF \
    && cmake --build /usr/local/src/sysrepo/build --parallel \
    && cmake --install /usr/local/src/sysrepo/build \
    && ldconfig

# Go's build cache does not detect changes to C libraries.
ENV CGO_CPPFLAGS="-DWANCONFIG_LIBYANG=${LIBYANG_COMMIT} -DWANCONFIG_SYSREPO=${SYSREPO_COMMIT}"

FROM base AS static-libraries
ARG LIBYANG_CMAKE_FLAGS
ARG SYSREPO_CMAKE_FLAGS
RUN cmake -S /usr/local/src/libyang -B /tmp/libyang-static \
        -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/opt/mwan/cgo \
        ${LIBYANG_CMAKE_FLAGS} -DENABLE_TOOLS=OFF -DBUILD_SHARED_LIBS=OFF -DBUILD_TESTING=OFF \
    && cmake --build /tmp/libyang-static --parallel \
    && cmake --install /tmp/libyang-static \
    && cmake -S /usr/local/src/sysrepo -B /tmp/sysrepo-static \
        -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/opt/mwan/cgo \
        -DCMAKE_PREFIX_PATH=/opt/mwan/cgo ${SYSREPO_CMAKE_FLAGS} \
        -DBUILD_SHARED_LIBS=OFF -DBUILD_TESTING=OFF \
    && cmake --build /tmp/sysrepo-static --parallel \
    && DESTDIR=/tmp/sysrepo-install cmake --install /tmp/sysrepo-static \
    && cp -R /tmp/sysrepo-install/opt/mwan/cgo/. /opt/mwan/cgo/
COPY daemon/pkgconfig.awk /tmp/pkgconfig.awk
RUN awk -f /tmp/pkgconfig.awk /opt/mwan/cgo/lib/pkgconfig/libyang.pc > /tmp/libyang.pc \
    && mv /tmp/libyang.pc /opt/mwan/cgo/lib/pkgconfig/libyang.pc

FROM go-toolchain AS ovspatch-builder
# Compile ovspatch first. The ovs-parser stage uses this binary to verify
# patches/manifest.json digests and git tree hashes before configure runs.
WORKDIR /src/packaging
COPY packaging/go.mod packaging/go.sum ./
COPY packaging/cmd/ovspatch ./cmd/ovspatch
COPY packaging/internal ./internal
COPY packaging/ovspatch ./ovspatch
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 go build -o /usr/local/bin/ovspatch ./cmd/ovspatch

FROM go-toolchain AS ovs-parser
# This package contains C source code, and _all means the package is the same
# for every CPU type. Docker compiles that source for the CPU of the build machine.
# I do not know why NVIDIA arranges the repository by CPU type or why the card folder leaves the source package out. ¯\_(ツ)_/¯
ARG OVS_SOURCE_URL=https://linux.mellanox.com/public/repo/doca/3.6.1/ubuntu22.04/x86_64/pool/openvswitch-source_3.6.1000-1_all.deb
ARG OVS_SOURCE_SHA256=fb0c09492ecae0f3d9a2de56d2608d2564967c608293aa7c7923a153bf91d1fd
ADD --checksum=sha256:${OVS_SOURCE_SHA256} ${OVS_SOURCE_URL} /tmp/ovs-source.deb
COPY --from=ovspatch-builder /usr/local/bin/ovspatch /usr/local/bin/ovspatch
COPY patches /src/patches
WORKDIR /usr/src/openvswitch

RUN dpkg-deb -x /tmp/ovs-source.deb /tmp/ovs-source
RUN tar -xzf /tmp/ovs-source/usr/src/openvswitch/openvswitch.tar.gz --strip-components=1
# Omit -prepare-debian because ovs-parser compiles only static
# libopenvswitch.a for Go cgo OpenFlow parsing rather than Debian packages.
RUN /usr/local/bin/ovspatch apply -manifest /src/patches/manifest.json -source doca-openvswitch -dir /usr/src/openvswitch -archive /tmp/ovs-source.deb
RUN ./configure --disable-maintainer-mode --disable-introspect --disable-ssl --disable-shared --enable-static
RUN make -j"$(nproc)" include/odp-netlink.h include/odp-netlink-macros.h lib/ovsdb-server-idl.h lib/vswitch-idl.h
RUN make -j"$(nproc)" lib/libopenvswitch.la
RUN strip --strip-debug lib/.libs/libopenvswitch.a

FROM base AS builder
WORKDIR /src/daemon
COPY daemon/go.mod /src/daemon/go.mod
COPY core/go.mod /src/core/go.mod
COPY proto/go.mod /src/proto/go.mod
COPY install/go.mod /src/install/go.mod
RUN mkdir -p /opt/mwan && cd /opt/mwan && go work init /src/daemon /src/core /src/proto /src/install
ENV GOWORK=/opt/mwan/go.work
COPY --from=ovs-parser /usr/src/openvswitch/lib/.libs/libopenvswitch.a /opt/parser/lib/
# daemon/internal/controller/modules/ovs/text_linux.c includes config.h and lib/nx-match.h.
COPY --from=ovs-parser --parents /usr/src/openvswitch/./config.h /usr/src/openvswitch/./include/**/*.h /usr/src/openvswitch/./lib/**/*.h /opt/parser/include/
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    go install github.com/bufbuild/buf/cmd/buf@v1.76.0 \
    && go install google.golang.org/protobuf/cmd/protoc-gen-go@v1.36.12 \
    && go install google.golang.org/grpc/cmd/protoc-gen-go-grpc@v1.6.2
RUN mkdir -p /cache/go-build /go/pkg/mod /go/pkg/sumdb /go/bin /src/daemon/.make \
    && chmod -R 0777 /opt/mwan /cache /go/pkg/mod /go/pkg/sumdb /go/bin /src/daemon/.make

FROM builder AS release
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    GOBIN=/usr/local/bin go install goodkind.io/go-makefile/cmd/go-mk@main
RUN apt-get update && apt-get install -y --no-install-recommends gh \
    && rm -rf /var/lib/apt/lists/*
COPY --from=static-libraries /opt/mwan/cgo /opt/mwan/cgo
ENV PKG_CONFIG_PATH=/opt/mwan/cgo/lib/pkgconfig

FROM builder AS network-tests
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        bird2 iproute2 kea-dhcp4-server kea-dhcp6-server openvswitch-switch radvd \
    && rm -rf /var/lib/apt/lists/*

FROM builder AS systemd-tests
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        iproute2 kea-dhcp4-server kea-dhcp6-server radvd \
        systemd systemd-sysv systemd-resolved dbus udev \
    && install -m 0644 /dev/null /etc/mwan-systemd-test-image \
    && rm -rf /var/lib/apt/lists/*
ENV container=docker
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
