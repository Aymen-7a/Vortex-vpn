package openvpn

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

type tunnel struct {
	ctx       context.Context
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	conn      net.Conn
	stack     *stack.Stack
	ep        *channel.Endpoint
	resolvers []netip.Addr
	dns       dnsCache
	v4, v6    bool
}

// newTunnel consumes fd even on failure. The socketpair acts as a private
// packet-oriented TUN, without a kernel route to any proxied destination.
func newTunnel(fd int, addresses, resolvers string, mtu int) (*tunnel, error) {
	f := os.NewFile(uintptr(fd), "OpenVPN TUN")
	defer f.Close()
	if mtu < 576 || mtu > 65535 {
		return nil, errors.New("invalid tunnel MTU")
	}
	conn, err := net.FileConn(f)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	t := &tunnel{
		ctx: ctx, cancel: cancel, conn: conn,
		stack: stack.New(stack.Options{
			NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
			// A mobile path can have a large bandwidth-delay product. Let
			// CUBIC grow the inner TCP window after loss without fixing
			// buffer sizes or replacing OpenVPN's outer transport policy.
			TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocolCUBIC, udp.NewProtocol},
		}),
		ep: channel.New(512, uint32(mtu), ""),
	}
	if err := t.configure(addresses, resolvers); err != nil {
		t.close()
		return nil, err
	}
	t.wg.Go(t.receive)
	t.wg.Go(t.send)
	return t, nil
}

func (t *tunnel) configure(addresses, resolvers string) error {
	if err := t.stack.CreateNIC(1, t.ep); err != nil {
		return errors.New(err.String())
	}
	for _, text := range strings.Split(addresses, ",") {
		addr, err := netip.ParseAddr(text)
		if err != nil || addr.IsUnspecified() || addr.IsMulticast() || addr.IsLoopback() || addr.Zone() != "" {
			return errors.New("invalid tunnel address")
		}
		addr = addr.Unmap()
		a := tcpip.ProtocolAddress{Protocol: protocol(addr), AddressWithPrefix: tcpip.AddrFromSlice(addr.AsSlice()).WithPrefix()}
		if err := t.stack.AddProtocolAddress(1, a, stack.AddressProperties{}); err != nil {
			return errors.New(err.String())
		}
		t.v4 = t.v4 || addr.Is4()
		t.v6 = t.v6 || addr.Is6()
	}
	if t.v4 {
		t.stack.AddRoute(tcpip.Route{NIC: 1, Destination: header.IPv4EmptySubnet})
	}
	if t.v6 {
		t.stack.AddRoute(tcpip.Route{NIC: 1, Destination: header.IPv6EmptySubnet})
	}

	// Fallback only when the server did not supply a DNS service. The address
	// is reached through the same virtual interface as all other traffic.
	if resolvers == "" {
		if t.v4 {
			resolvers = "1.1.1.1"
		} else {
			resolvers = "2606:4700:4700::1111"
		}
	}
	for _, text := range strings.Split(resolvers, ",") {
		addr, err := netip.ParseAddr(text)
		addr = addr.Unmap()
		if err == nil && addr.IsGlobalUnicast() && addr.Zone() == "" && ((t.v4 && addr.Is4()) || (t.v6 && addr.Is6())) {
			t.resolvers = append(t.resolvers, addr)
		}
	}
	return nil
}

func (t *tunnel) close() {
	t.cancel()
	t.conn.Close()
	t.wg.Wait()
	t.stack.Destroy()
}

func (t *tunnel) deliver(data []byte) {
	if len(data) == 0 {
		return
	}
	var proto tcpip.NetworkProtocolNumber
	switch data[0] >> 4 {
	case 4:
		proto = ipv4.ProtocolNumber
	case 6:
		proto = ipv6.ProtocolNumber
	default:
		return
	}
	// MakeWithData copies the packet before the receive slot is reused.
	p := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(data)})
	t.ep.InjectInbound(proto, p)
	p.DecRef()
}

func protocol(addr netip.Addr) tcpip.NetworkProtocolNumber {
	if addr.Is4() {
		return ipv4.ProtocolNumber
	}
	return ipv6.ProtocolNumber
}

func (t *tunnel) dial(ctx context.Context, network, address string) (net.Conn, error) {
	host, portText, err := net.SplitHostPort(address)
	if err != nil || host == "" {
		return nil, errors.New("invalid OpenVPN destination")
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		return nil, errors.New("invalid OpenVPN port")
	}
	if network == "tcp" && t.v4 && t.v6 {
		if _, parseErr := netip.ParseAddr(host); parseErr != nil {
			return t.dialDualStack(ctx, host, uint16(port))
		}
	}
	return t.dialFamily(ctx, network, host, uint16(port))
}

// Keep the normal IPv4 preference. If its DNS lookup or TCP handshake
// stalls, try IPv6 on this same authenticated interface after 250 ms.
// No application bytes are sent until the caller owns the winning socket.
func (t *tunnel) dialDualStack(parent context.Context, host string, port uint16) (net.Conn, error) {
	ctx, cancel := context.WithCancel(parent)
	var workers sync.WaitGroup
	defer workers.Wait()
	defer cancel()
	type result struct {
		conn net.Conn
		err  error
	}
	ready := make(chan result)
	start := func(network string) {
		workers.Go(func() {
			conn, err := t.dialFamily(ctx, network, host, port)
			select {
			case ready <- result{conn, err}:
			case <-ctx.Done():
				if err == nil {
					conn.Close()
				}
			}
		})
	}
	start("tcp4")
	timer := time.NewTimer(250 * time.Millisecond)
	defer timer.Stop()
	fallback := timer.C
	failed := 0
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-fallback:
			fallback = nil
			start("tcp6")
		case r := <-ready:
			if r.err == nil {
				return r.conn, nil
			}
			failed++
			if failed == 2 {
				return nil, r.err
			}
			if fallback != nil {
				fallback = nil
				start("tcp6")
			}
		}
	}
}

func (t *tunnel) dialFamily(ctx context.Context, network, host string, port uint16) (net.Conn, error) {
	addresses, err := t.resolve(ctx, network, host)
	if err != nil {
		return nil, err
	}
	for _, addr := range addresses {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		conn, err := t.connect(ctx, strings.HasPrefix(network, "tcp"), addr, port)
		if err == nil {
			return conn, nil
		}
	}
	return nil, errors.New("OpenVPN: destination unavailable")
}

func (t *tunnel) connect(ctx context.Context, stream bool, addr netip.Addr, port uint16) (net.Conn, error) {
	fa := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFromSlice(addr.AsSlice()), Port: port}
	if stream {
		return gonet.DialContextTCP(ctx, t.stack, fa, protocol(addr))
	}
	return gonet.DialUDP(t.stack, nil, &fa, protocol(addr))
}
