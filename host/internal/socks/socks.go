// Package socks is a small SOCKS5 server (CONNECT only, no auth).
//
// The browser sends every request to it, and it opens the outgoing
// connection with a dial function supplied by the caller. For WireGuard that
// dial function goes through the in-process tunnel; inside the OpenVPN
// container it is an ordinary dial that the container routes through tun0.
// Host names are resolved by the dial function, so DNS goes through the VPN too.
package socks

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DialFunc opens an outgoing connection, e.g. (*net.Dialer).DialContext.
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

const (
	repSuccess         = 0x00
	repGeneralFailure  = 0x01
	repNetUnreachable  = 0x03
	repHostUnreachable = 0x04
	repConnRefused     = 0x05
	repCmdNotSupported = 0x07
	repAddrUnsupported = 0x08

	handshakeTimeout = 20 * time.Second
	dialTimeout      = 30 * time.Second
	halfCloseGrace   = 15 * time.Second
)

type Server struct {
	ln   net.Listener
	dial DialFunc

	mu     sync.Mutex
	closed bool
	conns  map[net.Conn]struct{}
}

// Listen opens the listening socket. Call Serve to accept connections.
func Listen(addr string, dial DialFunc) (*Server, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	return &Server{ln: ln, dial: dial, conns: map[net.Conn]struct{}{}}, nil
}

// Port is the TCP port the server listens on.
func (s *Server) Port() int { return s.ln.Addr().(*net.TCPAddr).Port }

// Serve accepts connections until Close is called.
func (s *Server) Serve() error {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			if s.isClosed() {
				return nil
			}
			time.Sleep(100 * time.Millisecond)
			continue
		}
		if !s.track(c) {
			c.Close()
			return nil
		}
		go func() {
			defer s.untrack(c)
			s.handle(c)
		}()
	}
}

// Close stops listening and drops every open connection.
func (s *Server) Close() error {
	s.mu.Lock()
	s.closed = true
	conns := s.conns
	s.conns = map[net.Conn]struct{}{}
	s.mu.Unlock()
	err := s.ln.Close()
	for c := range conns {
		c.Close()
	}
	return err
}

func (s *Server) isClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

func (s *Server) track(c net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	s.conns[c] = struct{}{}
	return true
}

func (s *Server) untrack(c net.Conn) {
	s.mu.Lock()
	delete(s.conns, c)
	s.mu.Unlock()
}

func (s *Server) handle(c net.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(handshakeTimeout))
	br := bufio.NewReader(c)

	// Greeting: VER, NMETHODS, METHODS...
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(br, hdr); err != nil || hdr[0] != 5 {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	if !bytes.Contains(methods, []byte{0x00}) {
		c.Write([]byte{5, 0xff})
		return
	}
	if _, err := c.Write([]byte{5, 0x00}); err != nil {
		return
	}

	// Request: VER, CMD, RSV, ATYP, DST.ADDR, DST.PORT
	req := make([]byte, 4)
	if _, err := io.ReadFull(br, req); err != nil || req[0] != 5 {
		return
	}
	var host string
	switch req[3] {
	case 0x01:
		var b [4]byte
		if _, err := io.ReadFull(br, b[:]); err != nil {
			return
		}
		host = netip.AddrFrom4(b).String()
	case 0x04:
		var b [16]byte
		if _, err := io.ReadFull(br, b[:]); err != nil {
			return
		}
		host = netip.AddrFrom16(b).String()
	case 0x03:
		n, err := br.ReadByte()
		if err != nil {
			return
		}
		b := make([]byte, n)
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		host = string(b)
	default:
		reply(c, repAddrUnsupported)
		return
	}
	var pb [2]byte
	if _, err := io.ReadFull(br, pb[:]); err != nil {
		return
	}
	if req[1] != 0x01 { // only CONNECT
		reply(c, repCmdNotSupported)
		return
	}
	target := net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(pb[:]))))

	ctx, cancel := context.WithTimeout(context.Background(), dialTimeout)
	remote, err := s.dial(ctx, "tcp", target)
	cancel()
	if err != nil {
		reply(c, errorCode(err))
		return
	}
	if !s.track(remote) {
		remote.Close()
		return
	}
	defer s.untrack(remote)
	defer remote.Close()

	if err := reply(c, repSuccess); err != nil {
		return
	}
	c.SetDeadline(time.Time{})
	pipe(c, br, remote)
}

func reply(c net.Conn, code byte) error {
	_, err := c.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0})
	return err
}

func errorCode(err error) byte {
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "refused"):
		return repConnRefused
	case strings.Contains(msg, "network is unreachable"):
		return repNetUnreachable
	case strings.Contains(msg, "no such host"), strings.Contains(msg, "unreachable"),
		strings.Contains(msg, "timeout"), strings.Contains(msg, "timed out"):
		return repHostUnreachable
	default:
		return repGeneralFailure
	}
}

// pipe copies both ways. When one direction ends it half-closes the other
// side, then gives the other direction a short grace period to finish.
func pipe(client net.Conn, clientR io.Reader, remote net.Conn) {
	done := make(chan struct{}, 2)
	go func() {
		io.Copy(remote, clientR)
		closeWrite(remote)
		done <- struct{}{}
	}()
	go func() {
		io.Copy(client, remote)
		closeWrite(client)
		done <- struct{}{}
	}()
	<-done
	select {
	case <-done:
	case <-time.After(halfCloseGrace):
	}
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		if cw.CloseWrite() == nil {
			return
		}
	}
	c.Close()
}
