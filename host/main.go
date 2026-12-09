// browser-vpn-host is the helper program the Browser VPN extension talks to
// through Chrome native messaging. It runs one tunnel at a time for the
// browser profile that started it and exposes it as a SOCKS5 proxy on
// 127.0.0.1. Windows' own network settings are never changed.
//
// Run with "install" to register it with Chrome, Edge and Brave, or
// "uninstall" to remove it.
package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sync"
)

const (
	version  = "0.1.0"
	hostName = "com.browservpn.host"
	// Extension ID derived from the "key" in extension/manifest.json.
	extensionID = "lcalodlnjhjplimdifjiphffbgpbhjfg"
	maxMessage  = 8 << 20
)

var (
	out   *os.File // the browser's channel; nothing else may write here
	outMu sync.Mutex
)

func logf(format string, a ...any) { log.Printf(format, a...) }

func dataDir() string { return filepath.Join(os.Getenv("LOCALAPPDATA"), "BrowserVPN") }

func main() {
	if len(os.Args) >= 2 {
		switch os.Args[1] {
		case "install":
			exitWith(install())
			return
		case "uninstall":
			exitWith(uninstall())
			return
		case "version", "--version":
			fmt.Println(version)
			return
		}
	}
	if len(os.Args) < 2 {
		// Double-clicked (the setup .exe from the release): install, and keep
		// the window open so the result can be read.
		fmt.Println("Browser VPN helper " + version + " setup")
		fmt.Println()
		if err := install(); err != nil {
			fmt.Println("Error:", err)
		}
		fmt.Println()
		fmt.Println("Press Enter to close this window.")
		fmt.Scanln()
		return
	}

	// Started by the browser (it passes the extension origin as an argument).
	// Keep the real stdout for messages and send everything else to stderr,
	// so no library can corrupt the message stream.
	out = os.Stdout
	os.Stdout = os.Stderr
	setupLog()
	logf("helper %s started", version)

	s := &session{}
	defer s.stop()
	for {
		var n uint32
		if err := binary.Read(os.Stdin, binary.LittleEndian, &n); err != nil {
			if !errors.Is(err, io.EOF) {
				logf("read: %v", err)
			}
			logf("browser closed the connection, shutting down")
			return
		}
		if n > maxMessage {
			logf("message too large (%d bytes)", n)
			return
		}
		buf := make([]byte, n)
		if _, err := io.ReadFull(os.Stdin, buf); err != nil {
			return
		}
		var m request
		if err := json.Unmarshal(buf, &m); err != nil {
			send(map[string]any{"ok": false, "error": "bad message"})
			continue
		}
		s.handle(m)
	}
}

func exitWith(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		os.Exit(1)
	}
}

func setupLog() {
	dir := dataDir()
	os.MkdirAll(dir, 0o700)
	p := filepath.Join(dir, "host.log")
	if fi, err := os.Stat(p); err == nil && fi.Size() > 2<<20 {
		os.Rename(p, p+".old")
	}
	if f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
		log.SetOutput(io.MultiWriter(os.Stderr, f))
	}
	log.SetFlags(log.LstdFlags)
}

func send(v any) {
	b, err := json.Marshal(v)
	if err != nil {
		return
	}
	outMu.Lock()
	defer outMu.Unlock()
	binary.Write(out, binary.LittleEndian, uint32(len(b)))
	out.Write(b)
}

type request struct {
	ID       int    `json:"id"`
	Cmd      string `json:"cmd"`
	Type     string `json:"type"`
	Config   string `json:"config"`
	Username string `json:"username"`
	Password string `json:"password"`
}

type tunnel interface {
	Port() int
	Close()
}

type session struct {
	mu     sync.Mutex
	gen    int
	cancel context.CancelFunc
	tun    tunnel
}

func (s *session) handle(m request) {
	switch m.Cmd {
	case "hello":
		_, err := os.Stat(dockerExe())
		send(map[string]any{"id": m.ID, "ok": true, "version": version, "dockerInstalled": err == nil})
	case "connect":
		s.connect(m)
	case "disconnect":
		s.stop()
		send(map[string]any{"id": m.ID, "ok": true})
	default:
		send(map[string]any{"id": m.ID, "ok": false, "error": "unknown command " + m.Cmd})
	}
}

// stop cancels a connect in progress and closes the active tunnel.
func (s *session) stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stopLocked()
}

func (s *session) stopLocked() {
	s.gen++
	if s.cancel != nil {
		s.cancel()
		s.cancel = nil
	}
	if s.tun != nil {
		s.tun.Close()
		s.tun = nil
	}
}

func (s *session) current(gen int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.gen == gen
}

func (s *session) connect(m request) {
	s.mu.Lock()
	s.stopLocked()
	gen := s.gen
	ctx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel
	s.mu.Unlock()

	status := func(detail string) {
		if s.current(gen) {
			send(map[string]any{"event": "status", "state": "connecting", "detail": detail})
		}
	}
	onEvent := func(kind string, err error) {
		if !s.current(gen) {
			return
		}
		if kind == "down" {
			send(map[string]any{"event": "down", "error": err.Error()})
			return
		}
		send(map[string]any{"event": "status", "state": kind})
	}

	go func() {
		logf("connecting (%s)", m.Type)
		var t tunnel
		var err error
		switch m.Type {
		case "wireguard":
			var wt *wgTunnel
			if wt, err = startWireGuard(ctx, m.Config, status); err == nil {
				t = wt
			}
		case "openvpn":
			var ot *ovpnTunnel
			if ot, err = startOpenVPN(ctx, m.Config, m.Username, m.Password, status, onEvent); err == nil {
				t = ot
			}
		default:
			err = fmt.Errorf("unknown profile type %q", m.Type)
		}

		s.mu.Lock()
		if s.gen != gen {
			s.mu.Unlock()
			if t != nil {
				t.Close()
			}
			send(map[string]any{"id": m.ID, "ok": false, "error": "cancelled"})
			return
		}
		s.cancel = nil
		cancel()
		if err != nil {
			s.mu.Unlock()
			logf("connect failed: %v", err)
			send(map[string]any{"id": m.ID, "ok": false, "error": capitalize(err.Error())})
			return
		}
		s.tun = t
		s.mu.Unlock()
		send(map[string]any{"id": m.ID, "ok": true, "port": t.Port()})
	}()
}

func capitalize(s string) string {
	if s == "" || s[0] < 'a' || s[0] > 'z' {
		return s
	}
	return string(s[0]-32) + s[1:]
}
