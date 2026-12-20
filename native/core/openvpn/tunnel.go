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
			NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
			TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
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

func (t *tunnel) receive() {
	defer t.cancel()
	buf := make([]byte, 65536)
	for {
		n, err := t.conn.Read(buf)
		if err != nil {
			return
		}
		if n == 0 {
			continue
		}
		var proto tcpip.NetworkProtocolNumber
		switch buf[0] >> 4 {
		case 4:
			proto = ipv4.ProtocolNumber
		case 6:
			proto = ipv6.ProtocolNumber
		default:
			continue
		}
		p := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(buf[:n])})
		t.ep.InjectInbound(proto, p)
		p.DecRef()
	}
}

func (t *tunnel) send() {
	defer t.cancel()
	for {
		p := t.ep.ReadContext(t.ctx)
		if p == nil {
			return
		}
		v := p.ToView()
		p.DecRef()
		_, err := t.conn.Write(v.AsSlice())
		v.Release()
		if err != nil {
			return
		}
	}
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
	addresses, err := t.resolve(ctx, network, host)
	if err != nil {
		return nil, err
	}
	for _, addr := range addresses {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		conn, err := t.connect(ctx, strings.HasPrefix(network, "tcp"), addr, uint16(port))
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
