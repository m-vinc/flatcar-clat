FROM docker.io/library/golang:1.25-bookworm AS build

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
      clang \
      libbpf-dev \
      linux-libc-dev && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /src

ARG NM_COMMIT=62c8e8b2caebbb86182c79223c0109048eac154e
ARG NM_BPF_SHA256=ca9889d456106609041a9f5fd8514b3370ab1696fd4b930613a79470adb48878
ARG NM_HEADER_SHA256=3fc9aa44046478f1590286ac1dd95a5ac8292e832d87a4fc98c8edf6e9d9dc39
ARG NM_LICENSE_SHA256=8177f97513213526df2cf6184d8ff986c675afb514d4e68a404010521b880643

ADD --checksum=sha256:${NM_BPF_SHA256} \
    https://raw.githubusercontent.com/NetworkManager/NetworkManager/${NM_COMMIT}/src/core/bpf/clat.bpf.c \
    /src/bpf/clat.bpf.c

ADD --checksum=sha256:${NM_HEADER_SHA256} \
    https://raw.githubusercontent.com/NetworkManager/NetworkManager/${NM_COMMIT}/src/core/bpf/clat.h \
    /src/bpf/clat.h

ADD --checksum=sha256:${NM_LICENSE_SHA256} \
    https://raw.githubusercontent.com/NetworkManager/NetworkManager/${NM_COMMIT}/COPYING \
    /src/COPYING

COPY go.mod go.sum ./
RUN go mod download

COPY *.go ./

RUN clang \
      -O2 -g \
      -target bpfel \
      $([ "$(uname -m)" = x86_64 ] && echo -D__x86_64__) \
      -I/usr/include/$(gcc -dumpmachine) \
      -c bpf/clat.bpf.c \
      -o clat.bpf.o

RUN CGO_ENABLED=0 go build \
      -trimpath \
      -ldflags='-s -w' \
      -o /out/nm-clat \
      .

FROM scratch AS runtime

COPY --from=build /out/nm-clat /nm-clat
COPY --from=build /src/clat.bpf.o /clat.bpf.o
COPY --from=build /src/COPYING /LICENSE

ENTRYPOINT ["/nm-clat"]

FROM build AS sysext-build

RUN apt-get update && \
    apt-get install -y --no-install-recommends squashfs-tools && \
    rm -rf /var/lib/apt/lists/*

COPY packaging/flatcar-clat@.service /src/packaging/
COPY scripts/package-sysext.sh /src/scripts/

ARG TARGETARCH
RUN /src/scripts/package-sysext.sh "$TARGETARCH"

FROM scratch AS sysext

COPY --from=sysext-build /out/flatcar-clat.raw /flatcar-clat.raw

FROM build AS package-build

ARG NFPM_VERSION=v2.43.0
RUN go install github.com/goreleaser/nfpm/v2/cmd/nfpm@${NFPM_VERSION}

COPY packaging/flatcar-clat@.service packaging/flatcar-clat.initd packaging/nfpm.yaml /src/packaging/

ARG TARGETARCH
ARG CLAT_VERSION=0.2.0
RUN mkdir -p /out/rpm /out/apk && \
    export TARGETARCH CLAT_VERSION && \
    nfpm package --config /src/packaging/nfpm.yaml --packager rpm --target /out/rpm/flatcar-clat.rpm && \
    nfpm package --config /src/packaging/nfpm.yaml --packager apk --target /out/apk/flatcar-clat.apk

FROM scratch AS rpm

COPY --from=package-build /out/rpm/flatcar-clat.rpm /flatcar-clat.rpm

FROM scratch AS apk

COPY --from=package-build /out/apk/flatcar-clat.apk /flatcar-clat.apk
