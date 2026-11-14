package main

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

type bpfConfig struct {
	Local6       [16]byte
	Prefix       [16]byte
	Local4       [4]byte
	PrefixLength uint32
}

type session struct {
	device     netlink.Link
	local4     netip.Addr
	local6     netip.Addr
	addresses  []*netlink.Addr
	routes     []*netlink.Route
	links      []link.Link
	collection *ebpf.Collection
}

func startSession(ctx context.Context, opts options, ad advertisement) (_ *session, result error) {
	device, err := netlink.LinkByName(opts.device)
	if err != nil {
		return nil, err
	}

	if device.Attrs().EncapType != "ether" {
		return nil, errors.New("only Ethernet interfaces are supported")
	}

	routes, err := netlink.RouteGet(net.IP(ad.prefix.Addr().AsSlice()))
	if err != nil {
		return nil, err
	}

	if len(routes) != 1 || routes[0].LinkIndex != device.Attrs().Index || !routes[0].Gw.Equal(net.IP(ad.router.AsSlice())) {
		return nil, errors.New("advertising router does not match the selected IPv6 route")
	}

	local4, err := netip.ParseAddr(opts.local4)
	if err != nil || !netip.MustParsePrefix("192.0.0.0/29").Contains(local4) || local4 == netip.MustParseAddr("192.0.0.0") {
		return nil, errors.New("--local-v4 must be a dedicated address in 192.0.0.1-192.0.0.7")
	}

	local6, err := chooseAddress(device, opts.local6)
	if err != nil {
		return nil, err
	}

	active := &session{
		device: device,
		local4: local4,
		local6: local6,
	}

	defer func() {
		if result != nil {
			active.Close()
		}
	}()
	if err := active.addAddress(ctx, local6, 128); err != nil {
		return nil, err
	}

	if err := active.addAddress(ctx, local4, 32); err != nil {
		return nil, err
	}

	if err := active.loadBPF(opts.object, ad); err != nil {
		return nil, err
	}

	if err := active.addRoutes(opts.routes, opts.defaultRoute, ad); err != nil {
		return nil, err
	}

	return active, nil
}

func (s *session) loadBPF(object string, ad advertisement) error {
	spec, err := ebpf.LoadCollectionSpec(object)
	if err != nil {
		return err
	}

	delete(spec.Programs, "nm_clat_ingress_rawip")
	delete(spec.Programs, "nm_clat_egress_rawip")
	s.collection, err = ebpf.NewCollection(spec)
	if err != nil {
		return fmt.Errorf("load BPF: %w", err)
	}

	variable := s.collection.Variables["config"]
	if variable == nil {
		return errors.New("BPF object has no config variable")
	}

	config := bpfConfig{
		Local6:       s.local6.As16(),
		Prefix:       ad.prefix.Addr().As16(),
		Local4:       s.local4.As4(),
		PrefixLength: uint32(ad.prefix.Bits()),
	}

	if err := variable.Set(config); err != nil {
		return err
	}

	if err := s.attach("nm_clat_ingress_eth", ebpf.AttachTCXIngress); err != nil {
		return err
	}

	if err := s.attach("nm_clat_egress_eth", ebpf.AttachTCXEgress); err != nil {
		return err
	}

	return nil
}

func (s *session) addRoutes(destinations []string, defaultRoute bool, ad advertisement) error {
	destinations = append([]string(nil), destinations...)
	if defaultRoute {
		defaults, err := existingRoutes(nil)
		if err != nil {
			return err
		}

		if len(defaults) != 0 {
			return errors.New("refusing CLAT default route: an IPv4 default already exists")
		}

		destinations = append(destinations, "0.0.0.0/0")
	}

	for _, destination := range destinations {
		_, subnet, err := net.ParseCIDR(destination)
		if err != nil {
			return err
		}

		existing, err := existingRoutes(subnet)
		if err != nil {
			return err
		}

		if len(existing) != 0 {
			return fmt.Errorf("refusing CLAT route %s: destination already has a route", destination)
		}

		route := &netlink.Route{
			LinkIndex: s.device.Attrs().Index,
			Dst:       subnet,
			Src:       net.IP(s.local4.AsSlice()),
			Via: &netlink.Via{
				AddrFamily: unix.AF_INET6,
				Addr:       net.IP(ad.router.AsSlice()),
			},
			Table:    unix.RT_TABLE_MAIN,
			Protocol: 186,
			MTU:      1252,
			Priority: 464,
		}

		if err := netlink.RouteAdd(route); err != nil {
			return fmt.Errorf("add CLAT route %s: %w", destination, err)
		}

		s.routes = append(s.routes, route)
	}

	return nil
}

func (s *session) attach(name string, attach ebpf.AttachType) error {
	program := s.collection.Programs[name]
	if program == nil {
		return fmt.Errorf("missing BPF program %s", name)
	}

	attached, err := link.AttachTCX(link.TCXOptions{
		Interface: s.device.Attrs().Index,
		Program:   program,
		Attach:    attach,
	})
	if err != nil {
		return fmt.Errorf("attach %s: %w", name, err)
	}

	s.links = append(s.links, attached)
	return nil
}

func chooseAddress(device netlink.Link, requested string) (netip.Addr, error) {
	addresses, err := netlink.AddrList(device, netlink.FAMILY_V6)
	if err != nil {
		return netip.Addr{}, err
	}

	routes, err := netlink.RouteList(device, netlink.FAMILY_V6)
	if err != nil {
		return netip.Addr{}, err
	}

	var chosen netip.Addr
	if requested != "" {
		chosen, err = netip.ParseAddr(requested)
		if err != nil || !chosen.Is6() || !chosen.IsGlobalUnicast() {
			return netip.Addr{}, errors.New("invalid --local-v6")
		}
	}

	for _, address := range addresses {
		subnet, ok := addressSubnet(address, routes)
		if !ok {
			continue
		}
		if chosen.IsValid() {
			if subnet.Contains(chosen) {
				return chosen, nil
			}

			continue
		}

		raw := subnet.Addr().As16()
		if _, err := rand.Read(raw[8:]); err != nil {
			return netip.Addr{}, err
		}

		raw[8] &^= 3
		return netip.AddrFrom16(raw), nil
	}

	return netip.Addr{}, errors.New("no usable on-link /64 IPv6 address; configure SLAAC first")
}

func (s *session) addAddress(ctx context.Context, ip netip.Addr, bits int) error {
	family := netlink.FAMILY_V6
	if ip.Is4() {
		family = netlink.FAMILY_V4
	}

	existing, err := netlink.AddrList(nil, family)
	if err != nil {
		return err
	}

	for _, address := range existing {
		if address.IP.Equal(net.IP(ip.AsSlice())) {
			return fmt.Errorf("CLAT address %s already exists", ip)
		}
	}

	address, err := netlink.ParseAddr(fmt.Sprintf("%s/%d", ip, bits))
	if err != nil {
		return err
	}

	address.PreferedLft = 0
	address.ValidLft = int(^uint32(0))
	address.Flags = unix.IFA_F_NOPREFIXROUTE

	if err := netlink.AddrAdd(s.device, address); err != nil {
		return err
	}

	if err := netlink.AddrReplace(s.device, address); err != nil {
		return err
	}

	s.addresses = append(s.addresses, address)
	if ip.Is4() {
		return nil
	}

	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		addresses, err := netlink.AddrList(s.device, family)
		if err != nil {
			return err
		}

		for _, current := range addresses {
			if !current.IP.Equal(address.IP) {
				continue
			}

			if current.Flags&unix.IFA_F_DADFAILED != 0 {
				return errors.New("CLAT IPv6 duplicate address detection failed")
			}

			if current.Flags&unix.IFA_F_TENTATIVE == 0 {
				return nil
			}
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}

	return errors.New("CLAT IPv6 duplicate address detection timed out")
}

func (s *session) Close() {
	for i := len(s.routes) - 1; i >= 0; i-- {
		if err := netlink.RouteDel(s.routes[i]); err != nil {
			log.Printf("remove CLAT route: %v", err)
		}
	}

	for i := len(s.links) - 1; i >= 0; i-- {
		if err := s.links[i].Close(); err != nil {
			log.Printf("detach CLAT: %v", err)
		}
	}

	if s.collection != nil {
		s.collection.Close()
	}

	for i := len(s.addresses) - 1; i >= 0; i-- {
		if err := netlink.AddrDel(s.device, s.addresses[i]); err != nil {
			log.Printf("remove CLAT address: %v", err)
		}
	}
}

func existingRoutes(destination *net.IPNet) ([]netlink.Route, error) {
	filter := &netlink.Route{
		Dst:   destination,
		Table: unix.RT_TABLE_MAIN,
	}

	return netlink.RouteListFiltered(
		netlink.FAMILY_V4,
		filter,
		netlink.RT_FILTER_DST|netlink.RT_FILTER_TABLE,
	)
}

func addressSubnet(address netlink.Addr, routes []netlink.Route) (netip.Prefix, bool) {
	ip, ok := netip.AddrFromSlice(address.IP)
	if !ok || !ip.IsGlobalUnicast() || address.Flags&(unix.IFA_F_TENTATIVE|unix.IFA_F_DADFAILED|unix.IFA_F_DEPRECATED) != 0 {
		return netip.Prefix{}, false
	}

	ones, bits := address.Mask.Size()
	if bits == 128 && ones == 64 {
		return netip.PrefixFrom(ip, 64).Masked(), true
	}

	for _, route := range routes {
		if route.Dst == nil || len(route.Gw) != 0 || !route.Dst.Contains(address.IP) {
			continue
		}

		ones, bits := route.Dst.Mask.Size()
		if bits == 128 && ones == 64 {
			return netip.PrefixFrom(ip, 64).Masked(), true
		}
	}

	return netip.Prefix{}, false
}
