package main

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"browservpn/host/internal/socks"
)

// WireGuard runs entirely inside this process: wireguard-go talks to the
// server over a normal UDP socket, and a user-space TCP/IP stack (gVisor
// netstack) stands in for a network adapter. Windows never sees a new
// adapter or route, so nothing outside the browser is affected.

const handshakeWait = 20 * time.Second

type wgPeer struct {
	publicKey, presharedKey, endpoint string
	allowedIPs                        []netip.Prefix
	keepalive                         int
}

type wgConfig struct {
	privateKey string
	addresses  []netip.Addr
	dns        []netip.Addr
	mtu        int
	peers      []wgPeer
}

func parseWireGuard(text string) (*wgConfig, error) {
	cfg := &wgConfig{mtu: 1420}
	section := ""
	for n, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if i := strings.IndexAny(line, "#;"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			if section == "peer" {
				cfg.peers = append(cfg.peers, wgPeer{})
			}
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("line %d isn't a 'Key = Value' setting", n+1)
		}
		key = strings.ToLower(strings.TrimSpace(key))
		val = strings.TrimSpace(val)
		switch section {
		case "interface":
			switch key {
			case "privatekey":
				cfg.privateKey = val
			case "address":
				for _, part := range splitList(val) {
					addr, err := parseAddrOrPrefix(part)
					if err != nil {
						return nil, fmt.Errorf("line %d: bad Address %q", n+1, part)
					}
					cfg.addresses = append(cfg.addresses, addr)
				}
			case "dns":
				for _, part := range splitList(val) {
					if a, err := netip.ParseAddr(part); err == nil { // skip search domains
						cfg.dns = append(cfg.dns, a)
					}
				}
			case "mtu":
				m, err := strconv.Atoi(val)
				if err != nil || m < 576 || m > 9000 {
					return nil, fmt.Errorf("line %d: bad MTU %q", n+1, val)
				}
				cfg.mtu = m
			}
		case "peer":
			p := &cfg.peers[len(cfg.peers)-1]
			switch key {
			case "publickey":
				p.publicKey = val
			case "presharedkey":
				p.presharedKey = val
			case "endpoint":
				p.endpoint = val
			case "allowedips":
				for _, part := range splitList(val) {
					pfx, err := netip.ParsePrefix(part)
					if err != nil {
						return nil, fmt.Errorf("line %d: bad AllowedIPs entry %q", n+1, part)
					}
					p.allowedIPs = append(p.allowedIPs, pfx.Masked())
				}
			case "persistentkeepalive":
				if strings.EqualFold(val, "off") {
					continue
				}
				k, err := strconv.Atoi(val)
				if err != nil || k < 0 || k > 65535 {
					return nil, fmt.Errorf("line %d: bad PersistentKeepalive %q", n+1, val)
				}
				p.keepalive = k
			}
		default:
			return nil, fmt.Errorf("line %d is outside an [Interface] or [Peer] section", n+1)
		}
	}

	switch {
	case cfg.privateKey == "":
		return nil, errors.New("the config has no PrivateKey in [Interface]")
	case len(cfg.addresses) == 0:
		return nil, errors.New("the config has no Address in [Interface]")
	case len(cfg.peers) == 0:
		return nil, errors.New("the config has no [Peer] section")
	}
	for i, p := range cfg.peers {
		if p.publicKey == "" || p.endpoint == "" {
			return nil, fmt.Errorf("[Peer] %d needs both PublicKey and Endpoint", i+1)
		}
		if len(p.allowedIPs) == 0 {
			return nil, fmt.Errorf("[Peer] %d has no AllowedIPs, so no traffic would use it", i+1)
		}
	}
	if len(cfg.dns) == 0 {
		cfg.dns = []netip.Addr{netip.MustParseAddr("1.1.1.1")}
		for _, a := range cfg.addresses {
			if a.Is6() {
				cfg.dns = append(cfg.dns, netip.MustParseAddr("2606:4700:4700::1111"))
				break
			}
		}
	}
	return cfg, nil
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func parseAddrOrPrefix(s string) (netip.Addr, error) {
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Addr(), nil
	}
	return netip.ParseAddr(s)
}

func keyHex(b64, what string) (string, error) {
	b, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(b) != 32 {
		return "", fmt.Errorf("the %s isn't a valid WireGuard key", what)
	}
	return hex.EncodeToString(b), nil
}

// uapi turns the config into wireguard-go's settings format. Endpoint host
// names are resolved here with the normal system DNS, because the tunnel
// can't carry traffic before it reaches the server.
func (c *wgConfig) uapi(ctx context.Context) (string, error) {
	var b strings.Builder
	k, err := keyHex(c.privateKey, "PrivateKey")
	if err != nil {
		return "", err
	}
	fmt.Fprintf(&b, "private_key=%s\nreplace_peers=true\n", k)
	for _, p := range c.peers {
		pub, err := keyHex(p.publicKey, "peer PublicKey")
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "public_key=%s\n", pub)
		if p.presharedKey != "" {
			psk, err := keyHex(p.presharedKey, "PresharedKey")
			if err != nil {
				return "", err
			}
			fmt.Fprintf(&b, "preshared_key=%s\n", psk)
		}
		ep, err := resolveEndpoint(ctx, p.endpoint)
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "endpoint=%s\n", ep)
		if p.keepalive > 0 {
			fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", p.keepalive)
		}
		b.WriteString("replace_allowed_ips=true\n")
		for _, a := range p.allowedIPs {
			fmt.Fprintf(&b, "allowed_ip=%s\n", a)
		}
	}
	return b.String(), nil
}

func resolveEndpoint(ctx context.Context, ep string) (string, error) {
	host, portStr, err := net.SplitHostPort(ep)
	if err != nil {
		return "", fmt.Errorf("bad Endpoint %q (expected host:port)", ep)
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return "", fmt.Errorf("bad port in Endpoint %q", ep)
	}
	if a, err := netip.ParseAddr(host); err == nil {
		return netip.AddrPortFrom(a, uint16(port)).String(), nil
	}
	rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupNetIP(rctx, "ip", host)
	if err != nil || len(addrs) == 0 {
		return "", fmt.Errorf("couldn't look up the VPN server %q: %v", host, err)
	}
	pick := addrs[0]
	for _, a := range addrs {
		if a.Unmap().Is4() {
			pick = a
			break
		}
	}
	return netip.AddrPortFrom(pick.Unmap(), uint16(port)).String(), nil
}

type wgTunnel struct {
	dev   *device.Device
	proxy *socks.Server
}

func (t *wgTunnel) Port() int { return t.proxy.Port() }

func (t *wgTunnel) Close() {
	t.proxy.Close()
	t.dev.Close()
}

func startWireGuard(ctx context.Context, text string, status func(string)) (*wgTunnel, error) {
	cfg, err := parseWireGuard(text)
	if err != nil {
		return nil, err
	}
	status("Looking up the WireGuard server…")
	settings, err := cfg.uapi(ctx)
	if err != nil {
		return nil, err
	}

	tunDev, tnet, err := netstack.CreateNetTUN(cfg.addresses, cfg.dns, cfg.mtu)
	if err != nil {
		return nil, fmt.Errorf("couldn't create the virtual network: %w", err)
	}
	// Our own logger: device.NewLogger writes to stdout, which is reserved
	// for messages to the browser.
	logger := &device.Logger{
		Verbosef: device.DiscardLogf,
		Errorf:   func(f string, a ...any) { logf("wireguard: "+f, a...) },
	}
	dev := device.NewDevice(tunDev, conn.NewDefaultBind(), logger)
	if err := dev.IpcSet(settings); err != nil {
		dev.Close()
		return nil, fmt.Errorf("WireGuard rejected the config: %w", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, fmt.Errorf("couldn't start WireGuard: %w", err)
	}

	status("Waiting for the WireGuard server to answer…")
	// WireGuard only handshakes when there is traffic, so send a DNS query.
	go func() {
		lctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		tnet.LookupContextHost(lctx, "cloudflare.com")
	}()
	deadline := time.Now().Add(handshakeWait)
	for !handshakeDone(dev) {
		if time.Now().After(deadline) {
			dev.Close()
			return nil, fmt.Errorf("the WireGuard server didn't answer within %d seconds. Check that the config is current, the server is online, and UDP to %s isn't blocked on this network",
				int(handshakeWait.Seconds()), cfg.peers[0].endpoint)
		}
		select {
		case <-ctx.Done():
			dev.Close()
			return nil, ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
	}

	proxy, err := socks.Listen("127.0.0.1:0", tnet.DialContext)
	if err != nil {
		dev.Close()
		return nil, fmt.Errorf("couldn't open the local proxy: %w", err)
	}
	go proxy.Serve()
	logf("wireguard: connected, proxy on 127.0.0.1:%d", proxy.Port())
	return &wgTunnel{dev: dev, proxy: proxy}, nil
}

func handshakeDone(dev *device.Device) bool {
	s, err := dev.IpcGet()
	if err != nil {
		return false
	}
	for _, line := range strings.Split(s, "\n") {
		if v, ok := strings.CutPrefix(line, "last_handshake_time_sec="); ok && v != "0" {
			return true
		}
	}
	return false
}
