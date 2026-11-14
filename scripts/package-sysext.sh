#!/bin/sh
set -eu

case "$1" in
  arm64)
    arch=arm64
    ;;
  amd64)
    arch=x86-64
    ;;
  *)
    echo 'unsupported sysext arch' >&2
    exit 1
    ;;
esac

root=/extension
metadata="$root/usr/lib/extension-release.d/extension-release.flatcar-clat"

mkdir -p \
  "$root/usr/bin" \
  "$root/usr/libexec/flatcar-clat" \
  "$root/usr/lib/extension-release.d" \
  "$root/usr/lib/systemd/system" \
  "$root/usr/share/licenses/flatcar-clat"

install -m 0755 /out/nm-clat "$root/usr/bin/flatcar-clat"
install -m 0644 /src/clat.bpf.o "$root/usr/libexec/flatcar-clat/clat.bpf.o"
install -m 0644 /src/COPYING "$root/usr/share/licenses/flatcar-clat/LICENSE"
install -m 0644 /src/packaging/flatcar-clat@.service "$root/usr/lib/systemd/system/"

printf 'ID=flatcar\nSYSEXT_LEVEL=1.0\narch=%s\n' "$arch" > "$metadata"

mksquashfs "$root" /out/flatcar-clat.raw \
  -noappend \
  -all-root \
  -comp xz \
  -processors 1

unsquashfs -cat /out/flatcar-clat.raw \
  usr/lib/extension-release.d/extension-release.flatcar-clat
