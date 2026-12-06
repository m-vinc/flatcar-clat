package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"
)

type options struct {
	device       string
	object       string
	local4       string
	local6       string
	prefix       string
	routes       routeFlags
	defaultRoute bool
	refresh      time.Duration
}

type routeFlags []string

func (r *routeFlags) String() string {
	return fmt.Sprint([]string(*r))
}

func (r *routeFlags) Set(value string) error {
	prefix, err := netip.ParsePrefix(value)
	if err != nil || !prefix.Addr().Is4() || prefix != prefix.Masked() {
		return fmt.Errorf("route must be a IPv4 prefix")
	}

	*r = append(*r, value)
	return nil
}

func main() {
	var opts options
	flag.StringVar(&opts.device, "interface", "", "interface to use")
	flag.StringVar(&opts.object, "object", "/clat.bpf.o", "NetworkManager BPF object")
	flag.StringVar(&opts.local4, "local-v4", "192.0.0.2", "dedicated CLAT IPv4 address in 192.0.0.0/29")
	flag.StringVar(&opts.local6, "local-v6", "", "dedicated CLAT IPv6 address; default to one in the interface's /64")
	flag.StringVar(&opts.prefix, "pref64", "", "select an advertised PREF64 when multiple are present")
	flag.Var(&opts.routes, "route", "IPv4 destination to translate, repeatable; no routes by default")
	flag.BoolVar(&opts.defaultRoute, "default-route", false, "add a CLAT IPv4 default route, only when no IPv4 default exists")
	flag.DurationVar(&opts.refresh, "neighbour-refresh", 50*time.Second, "solicit the gateway from the CLAT IPv6 address after this long without being probed for it; 0 solicits only at start and when the link comes back")
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, opts); err != nil && !errors.Is(err, context.Canceled) {
		log.Print(err)
		os.Exit(1)
	}
}

func run(ctx context.Context, opts options) error {
	if opts.device == "" {
		return errors.New("--interface is required")
	}

	if opts.refresh < 0 {
		return errors.New("--neighbour-refresh must not be negative")
	}

	conn, err := openDiscovery(opts.device, opts.prefix)
	if err != nil {
		return err
	}

	defer conn.Close()
	discoveryCtx, cancel := context.WithTimeout(ctx, 40*time.Second)
	ad, err := conn.discover(discoveryCtx)
	cancel()
	if err != nil {
		return fmt.Errorf("discover PREF64: %w", err)
	}

	if !time.Now().Before(ad.expires) {
		return errors.New("advertised PREF64 expired")
	}

	session, err := startSession(ctx, opts, ad)
	if err != nil {
		return err
	}

	defer session.Close()
	keeper, err := openNeighbourKeeper(opts.device, session.local6, ad.prefix.Addr(), opts.refresh)
	if err != nil {
		return fmt.Errorf("neighbour keeper: %w", err)
	}

	defer keeper.Close()
	keeperCtx, stopKeeper := context.WithCancel(ctx)
	defer stopKeeper()
	go keeper.run(keeperCtx)
	log.Printf("CLAT attached: interface=%s IPv4=%s IPv6=%s PREF64=%s router=%s", opts.device, session.local4, session.local6, ad.prefix, ad.router)
	return conn.watch(ctx, ad)
}

func (d *discovery) watch(ctx context.Context, ad advertisement) error {
	for {
		if time.Now().After(ad.expires) {
			return errors.New("PREF64 expired; detaching CLAT")
		}

		pollCtx, cancel := context.WithTimeout(ctx, min(30*time.Second, time.Until(ad.expires)))
		next, err := d.discover(pollCtx)
		cancel()
		if ctx.Err() != nil {
			return ctx.Err()
		}

		if errors.Is(err, context.DeadlineExceeded) {
			continue
		}

		if err != nil {
			return err
		}

		if next.prefix != ad.prefix || next.router != ad.router {
			return errors.New("PREF64 or router changed; restart loader to reconcile")
		}

		ad = next
	}
}
