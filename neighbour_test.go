package main

import (
	"bytes"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestSolicitationCarriesTargetAndLinkLayerAddress(t *testing.T) {
	gateway := netip.MustParseAddr("fe80::bc24:11ff:feea:dc86")
	hardware := net.HardwareAddr{0xbc, 0x24, 0x11, 0x38, 0xd8, 0x49}
	data, err := solicitation(gateway, hardware)
	if err != nil {
		t.Fatal(err)
	}

	if len(data) != 32 || data[0] != 135 || data[1] != 0 {
		t.Fatalf("unexpected header % x", data)
	}

	target, ok := solicitationTarget(data)
	if !ok || target != gateway {
		t.Fatalf("target %s %v", target, ok)
	}

	if data[24] != 1 || data[25] != 1 || !bytes.Equal(data[26:], hardware) {
		t.Fatalf("source link-layer option % x", data[24:])
	}
}

func TestSolicitationNeedsEthernet(t *testing.T) {
	if _, err := solicitation(netip.MustParseAddr("fe80::1"), nil); err == nil {
		t.Fatal("accepted an interface without a hardware address")
	}
}

func TestSolicitationTargetIgnoresOtherMessages(t *testing.T) {
	for _, data := range [][]byte{nil, make([]byte, 23), append([]byte{136}, make([]byte, 23)...), append([]byte{135, 1}, make([]byte, 22)...)} {
		if _, ok := solicitationTarget(data); ok {
			t.Fatalf("accepted % x", data)
		}
	}
}

func TestNextRetry(t *testing.T) {
	cases := []struct {
		retry, refresh, want time.Duration
	}{
		{10 * time.Second, 50 * time.Second, 20 * time.Second},
		{40 * time.Second, 50 * time.Second, 50 * time.Second},
		{50 * time.Second, 50 * time.Second, 50 * time.Second},
		{10 * time.Second, 0, 20 * time.Second},
		{40 * time.Second, 0, 0},
	}

	for _, c := range cases {
		if got := nextRetry(c.retry, c.refresh); got != c.want {
			t.Fatalf("nextRetry(%s, %s) = %s, want %s", c.retry, c.refresh, got, c.want)
		}
	}
}
