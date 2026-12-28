// Package hev connects the Android TUN packet processor to Xray's existing
// tun-in dispatcher. This is not a standalone SOCKS proxy or a network dialer.
package hev

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
)

const (
	maxSessions      = 512
	handshakeTimeout = 5 * time.Second
	connect          = 1
	forwardUDP       = 5 // HEV UDP-over-stream on loopback. Outbound packets remain UDP.
	doubleIPv4       = 0x11
	doubleIPv6       = 0x44
)

var errProtocol = errors.New("invalid local HEV frame")

type Dispatcher interface {
	HandleConnection(net.Conn, xnet.Destination)
}

type bridge struct {
	listener *net.TCPListener
	token    string
	handler  Dispatcher
	mu       sync.Mutex
	closed   bool
	clients  map[*net.TCPConn]struct{}
}

func listen(handler Dispatcher) (*bridge, error) {
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, err
	}
	return &bridge{listener: listener, token: rand.Text(), handler: handler, clients: make(map[*net.TCPConn]struct{})}, nil
}

func (b *bridge) serve() error {
	for {
		c, err := b.listener.AcceptTCP()
		if err != nil {
			return err
		}
		b.mu.Lock()
		if b.closed || len(b.clients) >= maxSessions {
			b.mu.Unlock()
			c.Close()
			continue
		}
		b.clients[c] = struct{}{}
		b.mu.Unlock()
		go b.run(c)
	}
}

func (b *bridge) close() {
	b.mu.Lock()
	b.closed = true
	b.listener.Close()
	for c := range b.clients {
		c.Close()
	}
	b.mu.Unlock()
}

func (b *bridge) run(c *net.TCPConn) {
	defer func() {
		c.Close()
		b.mu.Lock()
		delete(b.clients, c)
		b.mu.Unlock()
	}()
	if err := c.SetDeadline(time.Now().Add(handshakeTimeout)); err != nil {
		return
	}
	if err := b.authenticate(c); err != nil {
		return
	}
	conn, dst, err := openStream(c)
	if err != nil {
		return
	}
	if err := c.SetDeadline(time.Time{}); err != nil {
		return
	}
	b.handler.HandleConnection(conn, dst)
}

// The only supported peer is the bundled, pipelined HEV client. Its token is
// per TUN instance, never exported in a profile, file, log or process argument.
func (b *bridge) authenticate(c net.Conn) error {
	var methods [3]byte
	if _, err := io.ReadFull(c, methods[:]); err != nil {
		return err
	}
	if methods != [3]byte{5, 1, 2} {
		return errProtocol
	}
	if _, err := c.Write([]byte{5, 2}); err != nil {
		return err
	}
	var auth [9]byte
	if _, err := io.ReadFull(c, auth[:]); err != nil {
		return err
	}
	if auth[0] != 1 || auth[1] != 6 || string(auth[2:8]) != "vortex" || int(auth[8]) != len(b.token) {
		return errProtocol
	}
	pass := make([]byte, len(b.token))
	if _, err := io.ReadFull(c, pass); err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(pass, []byte(b.token)) != 1 {
		return errProtocol
	}
	_, err := c.Write([]byte{1, 0})
	return err
}

type stream struct {
	*net.TCPConn
	from, to net.Addr
}

func (s *stream) RemoteAddr() net.Addr { return s.from }
func (s *stream) LocalAddr() net.Addr  { return s.to }

// HEV source-address pairs carry the original app's IP and port. Returning
// the loopback address here would break Android per-application routing.
func readPair(r io.Reader, atyp byte) (netip.AddrPort, netip.AddrPort, error) {
	var zero netip.AddrPort
	width := 4
	if atyp == doubleIPv6 {
		width = 16
	} else if atyp != doubleIPv4 {
		return zero, zero, errProtocol
	}
	var pair [36]byte
	if _, err := io.ReadFull(r, pair[:2*(width+2)]); err != nil {
		return zero, zero, err
	}
	addr := func(p []byte) netip.AddrPort {
		ip, _ := netip.AddrFromSlice(p[:width])
		return netip.AddrPortFrom(ip, binary.BigEndian.Uint16(p[width:]))
	}
	src, dst := addr(pair[:]), addr(pair[width+2:])
	if src.Port() == 0 || dst.Port() == 0 {
		return zero, zero, errProtocol
	}
	return src, dst, nil
}

func openStream(c *net.TCPConn) (net.Conn, xnet.Destination, error) {
	var zero xnet.Destination
	var req [4]byte
	if _, err := io.ReadFull(c, req[:]); err != nil {
		return nil, zero, err
	}
	if req[0] != 5 || req[2] != 0 {
		return nil, zero, errProtocol
	}
	var src, dst netip.AddrPort
	switch req[1] {
	case connect:
		var err error
		src, dst, err = readPair(c, req[3])
		if err != nil {
			return nil, zero, err
		}
	case forwardUDP:
		// The IPv4 loopback relay is negotiated first. Endpoints are in every
		// subsequent packet, not in this empty SOCKS command address.
		var empty [6]byte
		if _, err := io.ReadFull(c, empty[:]); err != nil {
			return nil, zero, err
		}
		if req[3] != 1 || empty != [6]byte{} {
			return nil, zero, errProtocol
		}
	default:
		return nil, zero, errProtocol
	}
	if _, err := c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0}); err != nil {
		return nil, zero, err
	}
	if req[1] == connect {
		return &stream{c, net.TCPAddrFromAddrPort(src), net.TCPAddrFromAddrPort(dst)}, xnet.TCPDestination(xnet.IPAddress(dst.Addr().AsSlice()), xnet.Port(dst.Port())), nil
	}
	return newDatagrams(c)
}
