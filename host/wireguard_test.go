package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/curve25519"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

func genKey(t *testing.T) (priv, pub []byte) {
	priv = make([]byte, 32)
	rand.Read(priv)
	priv[0] &= 248
	priv[31] = (priv[31] & 127) | 64
	pub, err := curve25519.X25519(priv, curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	return priv, pub
}

// A WireGuard "server" in this process, with a web server on 10.99.0.1:80
// that is only reachable through the tunnel.
func TestWireGuardEndToEnd(t *testing.T) {
	sPriv, sPub := genKey(t)
	cPriv, cPub := genKey(t)

	stun, snet, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.99.0.1")}, nil, 1420)
	if err != nil {
		t.Fatal(err)
	}
	sdev := device.NewDevice(stun, conn.NewDefaultBind(), &device.Logger{Verbosef: device.DiscardLogf, Errorf: t.Logf})
	defer sdev.Close()
	err = sdev.IpcSet(fmt.Sprintf("private_key=%s\nlisten_port=51999\npublic_key=%s\nallowed_ip=10.99.0.2/32\n",
		hex.EncodeToString(sPriv), hex.EncodeToString(cPub)))
	if err != nil {
		t.Fatal(err)
	}
	sdev.Up()
	ln, err := snet.ListenTCP(&net.TCPAddr{Port: 80})
	if err != nil {
		t.Fatal(err)
	}
	go http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "hello through the tunnel")
	}))

	cfg := fmt.Sprintf(`# test config
[Interface]
PrivateKey = %s
Address = 10.99.0.2/32
DNS = 10.99.0.1

[Peer]
PublicKey = %s
Endpoint = 127.0.0.1:51999
AllowedIPs = 0.0.0.0/0, ::/0
`, base64.StdEncoding.EncodeToString(cPriv), base64.StdEncoding.EncodeToString(sPub))

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	tun, err := startWireGuard(ctx, cfg, func(s string) { t.Log("status:", s) })
	if err != nil {
		t.Fatal(err)
	}
	defer tun.Close()

	// SOCKS5 CONNECT to 10.99.0.1:80, then a plain HTTP request.
	c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", tun.Port()), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(15 * time.Second))
	c.Write([]byte{5, 1, 0})
	resp := make([]byte, 2)
	if _, err := io.ReadFull(c, resp); err != nil || resp[1] != 0 {
		t.Fatalf("greeting: %v %v", resp, err)
	}
	req := []byte{5, 1, 0, 1, 10, 99, 0, 1, 0, 0}
	binary.BigEndian.PutUint16(req[8:], 80)
	c.Write(req)
	rep := make([]byte, 10)
	if _, err := io.ReadFull(c, rep); err != nil || rep[1] != 0 {
		t.Fatalf("connect reply: %v %v", rep, err)
	}
	io.WriteString(c, "GET / HTTP/1.0\r\nHost: test\r\n\r\n")
	r, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(r.Body)
	if !strings.Contains(string(body), "hello through the tunnel") {
		t.Fatalf("unexpected body %q", body)
	}
}

func TestWireGuardBadConfig(t *testing.T) {
	for _, cfg := range []string{
		"",
		"[Interface]\nPrivateKey = abc\n",
		"[Interface]\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = x\nEndpoint = a:1\nAllowedIPs = 0.0.0.0/0\n",
	} {
		if _, err := parseWireGuard(cfg); err == nil {
			t.Errorf("expected an error for %q", cfg)
		}
	}
}

func TestSanitizeOVPN(t *testing.T) {
	in := "client\r\ndev tun\r\nblock-outside-dns\r\nuser nobody\r\nauth-user-pass\r\n<tls-auth>\r\nuser inside-block-kept\r\n</tls-auth>\r\nremote example.com 1194\r\n"
	out := sanitizeOVPN(in)
	for _, gone := range []string{"block-outside-dns", "user nobody", "auth-user-pass"} {
		if strings.Contains(out, gone) {
			t.Errorf("%q should have been removed:\n%s", gone, out)
		}
	}
	for _, kept := range []string{"client", "remote example.com 1194", "user inside-block-kept"} {
		if !strings.Contains(out, kept) {
			t.Errorf("%q should have been kept:\n%s", kept, out)
		}
	}
	if !ovpnNeedsAuth("client\nauth-user-pass\n") || ovpnNeedsAuth("client\nauth-user-pass\n<auth-user-pass>\na\nb\n</auth-user-pass>\n") {
		t.Error("ovpnNeedsAuth gave the wrong answer")
	}
}
