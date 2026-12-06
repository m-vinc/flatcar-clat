package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
)

const firstRetry = 10 * time.Second

type neighbourKeeper struct {
	device   *net.Interface
	local6   netip.Addr
	target   netip.Addr
	refresh  time.Duration
	sender   *icmp.PacketConn
	listener *icmp.PacketConn
}

func openNeighbourKeeper(device string, local6, target netip.Addr, refresh time.Duration) (_ *neighbourKeeper, result error) {
	iface, err := net.InterfaceByName(device)
	if err != nil {
		return nil, err
	}

	keeper := &neighbourKeeper{device: iface, local6: local6, target: target, refresh: refresh}
	defer func() {
		if result != nil {
			keeper.Close()
		}
	}()
	keeper.sender, err = icmp.ListenPacket("ip6:ipv6-icmp", local6.String())
	if err != nil {
		return nil, err
	}

	blocked := &ipv6.ICMPFilter{}
	blocked.SetAll(true)
	if err := keeper.sender.IPv6PacketConn().SetICMPFilter(blocked); err != nil {
		return nil, err
	}

	keeper.listener, err = icmp.ListenPacket("ip6:ipv6-icmp", "::")
	if err != nil {
		return nil, err
	}

	packet := keeper.listener.IPv6PacketConn()
	if err := packet.SetControlMessage(ipv6.FlagHopLimit|ipv6.FlagInterface, true); err != nil {
		return nil, err
	}

	solicitations := &ipv6.ICMPFilter{}
	solicitations.SetAll(true)
	solicitations.Accept(ipv6.ICMPTypeNeighborSolicitation)
	if err := packet.SetICMPFilter(solicitations); err != nil {
		return nil, err
	}

	return keeper, nil
}

func (k *neighbourKeeper) Close() {
	if k.sender != nil {
		k.sender.Close()
	}

	if k.listener != nil {
		k.listener.Close()
	}
}

func (k *neighbourKeeper) run(ctx context.Context) {
	confirmed := make(chan struct{}, 1)
	go k.solicitations(ctx, confirmed)
	links := make(chan netlink.LinkUpdate)
	done := make(chan struct{})
	defer close(done)
	if err := netlink.LinkSubscribe(links, done); err != nil {
		log.Printf("follow link state: %v", err)
		links = nil
	}

	up := true
	retry := firstRetry
	k.probe()
	timer := time.NewTimer(retry)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-confirmed:
			retry = firstRetry
			rearm(timer, k.refresh)
		case update, ok := <-links:
			if !ok {
				links = nil
				continue
			}

			if int(update.Index) != k.device.Index {
				continue
			}

			running := update.Flags&unix.IFF_RUNNING != 0
			if running && !up {
				retry = firstRetry
				k.probe()
				rearm(timer, retry)
			}

			up = running
		case <-timer.C:
			k.probe()
			retry = nextRetry(retry, k.refresh)
			rearm(timer, retry)
		}
	}
}

func nextRetry(retry, refresh time.Duration) time.Duration {
	if refresh <= 0 {
		if retry >= 4*firstRetry {
			return 0
		}

		return 2 * retry
	}

	return min(2*retry, refresh)
}

func rearm(timer *time.Timer, delay time.Duration) {
	timer.Stop()
	if delay > 0 {
		timer.Reset(delay)
	}
}

func (k *neighbourKeeper) gateway() (netip.Addr, error) {
	routes, err := netlink.RouteGet(net.IP(k.target.AsSlice()))
	if err != nil {
		return netip.Addr{}, err
	}

	if len(routes) != 1 || routes[0].LinkIndex != k.device.Index {
		return netip.Addr{}, errors.New("no route through the CLAT interface")
	}

	gateway, ok := netip.AddrFromSlice(routes[0].Gw)
	if !ok || !gateway.IsLinkLocalUnicast() {
		return netip.Addr{}, errors.New("the route has no link-local gateway")
	}

	return gateway, nil
}

func (k *neighbourKeeper) probe() {
	if err := k.solicit(); err != nil {
		log.Printf("refresh the gateway's neighbour entry for %s: %v", k.local6, err)
	}
}

func (k *neighbourKeeper) solicit() error {
	gateway, err := k.gateway()
	if err != nil {
		return err
	}

	data, err := solicitation(gateway, k.device.HardwareAddr)
	if err != nil {
		return err
	}

	control := &ipv6.ControlMessage{HopLimit: 255, IfIndex: k.device.Index}
	destination := &net.IPAddr{IP: net.IP(gateway.AsSlice()), Zone: k.device.Name}
	if _, err := k.sender.IPv6PacketConn().WriteTo(data, control, destination); err != nil {
		return fmt.Errorf("neighbour solicitation to %s: %w", gateway, err)
	}

	return nil
}

func solicitation(target netip.Addr, hardware net.HardwareAddr) ([]byte, error) {
	if len(hardware) != 6 {
		return nil, errors.New("the interface has no Ethernet address")
	}

	raw := target.As16()
	body := make([]byte, 0, 28)
	body = append(body, 0, 0, 0, 0)
	body = append(body, raw[:]...)
	body = append(body, 1, 1)
	body = append(body, hardware...)
	message := icmp.Message{
		Type: ipv6.ICMPTypeNeighborSolicitation,
		Body: &icmp.RawBody{Data: body},
	}

	return message.Marshal(nil)
}

func (k *neighbourKeeper) solicitations(ctx context.Context, confirmed chan<- struct{}) {
	buffer := make([]byte, 1500)
	packet := k.listener.IPv6PacketConn()
	for {
		if err := k.listener.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
			return
		}

		n, control, _, err := packet.ReadFrom(buffer)
		if ctx.Err() != nil {
			return
		}

		if err != nil {
			var timeout net.Error
			if errors.As(err, &timeout) && timeout.Timeout() {
				continue
			}

			log.Printf("read neighbour solicitations: %v", err)
			return
		}

		if control == nil || control.IfIndex != k.device.Index || control.HopLimit != 255 {
			continue
		}

		target, ok := solicitationTarget(buffer[:n])
		if !ok || target != k.local6 {
			continue
		}

		select {
		case confirmed <- struct{}{}:
		default:
		}
	}
}

func solicitationTarget(data []byte) (netip.Addr, bool) {
	if len(data) < 24 || data[0] != byte(ipv6.ICMPTypeNeighborSolicitation) || data[1] != 0 {
		return netip.Addr{}, false
	}

	return netip.AddrFrom16([16]byte(data[8:24])), true
}
