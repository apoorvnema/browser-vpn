// socksd is the proxy that runs inside the OpenVPN container (Linux).
// The container routes its traffic through tun0, and a firewall rule in
// entrypoint.sh stops this process from using any other interface.
package main

import (
	"flag"
	"log"
	"net"
	"time"

	"browservpn/host/internal/socks"
)

func main() {
	listen := flag.String("listen", "0.0.0.0:1080", "address to listen on")
	flag.Parse()

	d := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	srv, err := socks.Listen(*listen, d.DialContext)
	if err != nil {
		log.Fatalf("browser-vpn: proxy: %v", err)
	}
	log.Printf("browser-vpn: proxy listening on %s", *listen)
	log.Fatal(srv.Serve())
}
