#!/bin/sh
set -eu

cd "$(dirname "$0")/.."

arch=${1:-arm64}

case "$arch" in
  arm64|amd64)
    ;;
  *)
    echo 'architecture must be arm64 or amd64' >&2
    exit 1
    ;;
esac

output_directory="dist/$arch"
image="flatcar-clat:test-$arch"

mkdir -p "$output_directory"

build_image() {
  for parameter in NM_COMMIT NM_BPF_SHA256 NM_HEADER_SHA256 NM_LICENSE_SHA256; do
    value=$(printenv "$parameter" || true)

    if [ -n "$value" ]; then
      set -- "$@" --build-arg "$parameter=$value"
    fi
  done

  docker build \
    --platform "linux/$arch" \
    --file Containerfile \
    "$@" \
    .
}

build_image --target runtime --tag "$image"

docker tag "$image" flatcar-clat:test
docker save "$image" | gzip > "$output_directory/flatcar-clat-container.tar.gz"

build_image \
  --target sysext \
  --output "type=local,dest=$output_directory"

build_image \
  --target rpm \
  --output "type=local,dest=$output_directory"

build_image \
  --target apk \
  --output "type=local,dest=$output_directory"

docker image inspect "$image" --format '{{.Id}}' > "$output_directory/container-image-id.txt"

(
  cd "$output_directory"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum flatcar-clat.raw flatcar-clat.rpm flatcar-clat.apk flatcar-clat-container.tar.gz
  else
    shasum -a 256 flatcar-clat.raw flatcar-clat.rpm flatcar-clat.apk flatcar-clat-container.tar.gz
  fi
) > "$output_directory/SHA256SUMS"
