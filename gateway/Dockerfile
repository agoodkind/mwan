# syntax=docker/dockerfile:1
FROM golang:1.27.5-trixie AS go-toolchain

FROM go-toolchain AS base
ARG LIBYANG_COMMIT
ARG SYSREPO_COMMIT
ARG LIBYANG_CMAKE_FLAGS="-DCMAKE_DISABLE_FIND_PACKAGE_XXHash=ON"
ARG SYSREPO_CMAKE_FLAGS="-DREPO_PATH=/etc/sysrepo -DSR_HAVE_DLOPEN=OFF -DSYSREPO_UMASK=007 -DSYSREPO_GROUP=sysrepo -DNACM_SRMON_DATA_PERM=660 -DENABLE_EXAMPLES=OFF -DENABLE_SYSREPOCTL=OFF -DENABLE_SYSREPOCFG=OFF -DENABLE_SYSREPO_PLUGIND=OFF -DENABLE_SYSREPO_NOTIFD=OFF -DNOTIFD_SETUP=OFF -DREPO_SHM_SETUP=OFF"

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
COPY gateway/pkgconfig.awk /tmp/pkgconfig.awk
RUN awk -f /tmp/pkgconfig.awk /opt/mwan/cgo/lib/pkgconfig/libyang.pc > /tmp/libyang.pc \
    && mv /tmp/libyang.pc /opt/mwan/cgo/lib/pkgconfig/libyang.pc

FROM go-toolchain AS ovs-parser
# This package contains C source code, and _all means the package is the same
# for every CPU type. Docker compiles that source for the CPU of the build machine.
# I do not know why NVIDIA arranges the repository by CPU type or why the card folder leaves the source package out. ¯\_(ツ)_/¯
ARG OVS_SOURCE_URL=https://linux.mellanox.com/public/repo/doca/3.6.0/ubuntu22.04/x86_64/pool/openvswitch-source_3.6.0038-1_all.deb
ARG OVS_SOURCE_SHA256=95e26382c6fa21e7a63121297d268afac14eb79becbaba81be33ac55d60bae51
ADD --checksum=sha256:${OVS_SOURCE_SHA256} ${OVS_SOURCE_URL} /tmp/ovs-source.deb
WORKDIR /usr/src/openvswitch

RUN dpkg-deb -x /tmp/ovs-source.deb /tmp/ovs-source
RUN tar -xzf /tmp/ovs-source/usr/src/openvswitch/openvswitch.tar.gz --strip-components=1
RUN ./configure --disable-introspect --disable-ssl --disable-shared --enable-static
RUN make -j"$(nproc)"
RUN strip --strip-debug lib/.libs/libopenvswitch.a

FROM base AS builder
ENV GOWORK=off
WORKDIR /src/gateway
COPY --from=ovs-parser /usr/src/openvswitch/lib/.libs/libopenvswitch.a /opt/parser/lib/
# gateway/internal/ifmgr/modules/ovs/text_linux.c includes config.h and lib/nx-match.h.
COPY --from=ovs-parser --parents /usr/src/openvswitch/./config.h /usr/src/openvswitch/./include/**/*.h /usr/src/openvswitch/./lib/**/*.h /opt/parser/include/
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    go install github.com/bufbuild/buf/cmd/buf@v1.76.0 \
    && go install google.golang.org/protobuf/cmd/protoc-gen-go@v1.36.12 \
    && go install google.golang.org/grpc/cmd/protoc-gen-go-grpc@v1.6.2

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
        iproute2 kea-dhcp4-server kea-dhcp6-server radvd \
    && rm -rf /var/lib/apt/lists/*

FROM network-tests AS systemd-tests
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        systemd systemd-sysv systemd-resolved dbus iproute2 udev \
    && install -m 0644 /dev/null /etc/mwan-systemd-test-image \
    && rm -rf /var/lib/apt/lists/*
ENV container=docker
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]

FROM builder AS drift
RUN --mount=type=bind,source=gateway,target=/src/gateway \
    --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    go build -trimpath -buildvcs=false -o /usr/local/bin/mwan ./cmd/mwan
COPY gateway/go.mod /src/gateway/go.mod
COPY provider/go.mod /src/provider/go.mod
WORKDIR /tmp
RUN go work init /src/gateway /src/provider
ENV GOWORK=/tmp/go.work
WORKDIR /src/provider
