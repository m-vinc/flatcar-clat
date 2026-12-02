# flatcar-clat

Go loader for NetworkManager's CLAT eBPF program. Require a router advertising PREF64. Replace `eth0` with your interface.

## Build

```sh
./scripts/build.sh arm64
```

Use `amd64` for x86-64. Artifacts (sysext, RPM, APK, container) and checksums are in `dist/ARCH/`.

To change the upstream revision:

```sh
NM_COMMIT=<commit> \
NM_BPF_SHA256=<clat.bpf.c-sha256> \
NM_HEADER_SHA256=<clat.h-sha256> \
NM_LICENSE_SHA256=<COPYING-sha256> \
  ./scripts/build.sh arm64
```

## Test

```sh
./scripts/test.sh dist/arm64/flatcar-clat.raw
```

## Native Flatcar sysext

Copy `dist/arm64/flatcar-clat.raw` and `packaging/test.conf` to the VM, then run:

```sh
sudo install -D -m 0644 flatcar-clat.raw /etc/extensions/flatcar-clat.raw
sudo systemctl restart systemd-sysext.service
sudo systemctl daemon-reload
sudo install -D -m 0644 test.conf /etc/flatcar-clat/eth0.conf
sudo systemctl enable --now flatcar-clat@eth0.service
sudo journalctl -u flatcar-clat@eth0.service -f
```

## RPM (Rocky Linux, RHEL)

`dist/ARCH/flatcar-clat.rpm` installs the same loader, BPF object and unit
under `/usr`. Set `CLAT_VERSION` as a build argument to change the package
version.

```sh
sudo dnf install -y ./flatcar-clat.rpm
echo 'CLAT_ARGS=--default-route' | sudo tee /etc/flatcar-clat/eth0.conf
sudo systemctl enable --now flatcar-clat@eth0.service
```

## APK (Alpine Linux)

`dist/ARCH/flatcar-clat.apk` is unsigned and installs the same files with an
OpenRC service instead of the unit. Make one instance per interface:

```sh
apk add --allow-untrusted ./flatcar-clat.apk
ln -s flatcar-clat /etc/init.d/flatcar-clat.eth0
echo 'CLAT_ARGS=--default-route' > /etc/flatcar-clat/eth0.conf
rc-update add flatcar-clat.eth0 default
rc-service flatcar-clat.eth0 start
```

Logs go to syslog with the tag `flatcar-clat.eth0`.

## Container

Copy `dist/arm64/flatcar-clat-container.tar.gz` to the VM, then run:

```sh
docker load -i flatcar-clat-container.tar.gz
docker tag flatcar-clat:test-arm64 flatcar-clat:test
docker run --rm --name flatcar-clat --network host \
  --cap-drop ALL --cap-add NET_ADMIN --cap-add NET_RAW --cap-add BPF \
  --security-opt seccomp=unconfined \
  flatcar-clat:test --interface eth0 --route 1.1.1.1/32
```

Run only one loader per interface. The test config preserves native IPv4 and
routes only `1.1.1.1/32` through CLAT. For an IPv6-only VM, use `--default-route`.

## Verify and stop

```sh
ip -4 route get 1.1.1.1
ping -4 -c 3 1.1.1.1
curl -4 --connect-timeout 5 https://1.1.1.1/cdn-cgi/trace
sudo systemctl disable --now flatcar-clat@eth0.service
```

On Alpine, run `rc-service flatcar-clat.eth0 stop` and
`rc-update del flatcar-clat.eth0 default`.

Stop before replacing or removing the sysext. Restart `systemd-sysext.service`
and reload units after replacing it. Avoid SIGKILL: it can leave CLAT routes and
addresses behind.
