package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv6"
)

type advertisement struct {
	prefix  netip.Prefix
	router  netip.Addr
	expires time.Time
}

type discovery struct {
	socket           *icmp.PacketConn
	packet           *ipv6.PacketConn
	device           *net.Interface
	selected         netip.Prefix
	lastSolicitation time.Time
}

func openDiscovery(device, selection string) (*discovery, error) {
	iface, err := net.InterfaceByName(device)
	if err != nil {
		return nil, err
	}

	var selected netip.Prefix
	if selection != "" {
		selected, err = netip.ParsePrefix(selection)
		if err != nil || !validPrefix(selected) {
			return nil, errors.New("invalid --pref64")
		}
	}

	socket, err := icmp.ListenPacket("ip6:ipv6-icmp", "::")
	if err != nil {
		return nil, err
	}

	packet := socket.IPv6PacketConn()
	if err := packet.SetControlMessage(ipv6.FlagHopLimit|ipv6.FlagInterface, true); err != nil {
		socket.Close()
		return nil, err
	}

	filter := &ipv6.ICMPFilter{}
	filter.SetAll(true)
	filter.Accept(ipv6.ICMPTypeRouterAdvertisement)
	if err := packet.SetICMPFilter(filter); err != nil {
		socket.Close()
		return nil, err
	}

	return &discovery{
		socket:   socket,
		packet:   packet,
		device:   iface,
		selected: selected,
	}, nil
}

func (d *discovery) Close() {
	d.socket.Close()
}

func (d *discovery) discover(ctx context.Context) (advertisement, error) {
	if time.Since(d.lastSolicitation) >= 30*time.Second {
		message := icmp.Message{
			Type: ipv6.ICMPTypeRouterSolicitation,
			Body: &icmp.RawBody{Data: make([]byte, 4)},
		}

		data, err := message.Marshal(nil)
		if err != nil {
			return advertisement{}, err
		}

		control := &ipv6.ControlMessage{HopLimit: 255, IfIndex: d.device.Index}
		if _, err := d.packet.WriteTo(data, control, &net.IPAddr{IP: net.ParseIP("ff02::2"), Zone: d.device.Name}); err != nil {
			return advertisement{}, err
		}

		d.lastSolicitation = time.Now()
	}

	buffer := make([]byte, 4096)
	for {
		if err := ctx.Err(); err != nil {
			return advertisement{}, err
		}

		if err := d.socket.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
			return advertisement{}, err
		}

		n, control, peer, err := d.packet.ReadFrom(buffer)
		if err != nil {
			var timeout net.Error
			if errors.As(err, &timeout) && timeout.Timeout() {
				continue
			}

			return advertisement{}, err
		}

		source, ok := peer.(*net.IPAddr)
		if !ok || control == nil || control.IfIndex != d.device.Index || control.HopLimit != 255 {
			continue
		}

		router, ok := netip.AddrFromSlice(source.IP)
		if !ok || !router.IsLinkLocalUnicast() {
			continue
		}

		ad, found, err := parseAdvertisement(buffer[:n], d.selected, time.Now())
		if err != nil {
			return advertisement{}, err
		}

		if found {
			ad.router = router
			return ad, nil
		}
	}
}

func validPrefix(prefix netip.Prefix) bool {
	if !prefix.IsValid() || !prefix.Addr().Is6() || prefix.Addr().Is4In6() || !prefix.Addr().IsGlobalUnicast() || prefix != prefix.Masked() {
		return false
	}

	switch prefix.Bits() {
	case 32, 40, 48, 56, 64, 96:
		return true
	}

	return false
}

func parseAdvertisement(data []byte, selection netip.Prefix, now time.Time) (advertisement, bool, error) {
	if len(data) < 16 || data[0] != 134 || data[1] != 0 {
		return advertisement{}, false, nil
	}

	var found *advertisement
	for offset := 16; offset < len(data); {
		if len(data)-offset < 2 || data[offset+1] == 0 {
			return advertisement{}, false, errors.New("malformed RA option")
		}

		size := int(data[offset+1]) * 8
		if offset+size > len(data) {
			return advertisement{}, false, errors.New("truncated RA option")
		}

		option := data[offset : offset+size]
		offset += size
		if option[0] != 38 {
			continue
		}

		if size != 16 {
			return advertisement{}, false, errors.New("invalid PREF64 option size")
		}

		value := binary.BigEndian.Uint16(option[2:4])
		code := int(value & 7)
		lengths := []int{96, 64, 56, 48, 40, 32}
		if code >= len(lengths) {
			continue
		}

		var address [16]byte
		copy(address[:12], option[4:16])
		prefix := netip.PrefixFrom(netip.AddrFrom16(address), lengths[code])
		if !validPrefix(prefix) || (selection.IsValid() && prefix != selection) {
			continue
		}

		candidate := advertisement{
			prefix:  prefix,
			expires: now.Add(time.Duration(value>>3) * 8 * time.Second),
		}

		if found != nil && found.prefix != prefix {
			return advertisement{}, false, fmt.Errorf("multiple PREF64 prefixes advertised; select one with --pref64")
		}

		found = &candidate
	}

	if found == nil {
		return advertisement{}, false, nil
	}

	return *found, true, nil
}
