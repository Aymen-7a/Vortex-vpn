// Package openvpn connects an OpenVPN 3 client to an isolated userspace IP stack.
// Only the encrypted OpenVPN transport socket is protected from Android's VPN.
package openvpn

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/fdbased"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

type tunnelNet struct {
	stack     *stack.Stack
	fd        int
	resolvers []netip.Addr
	v4, v6    bool
}

func family(addr netip.Addr) tcpip.NetworkProtocolNumber {
	if addr.Is4() {
		return ipv4.ProtocolNumber
	}
	return ipv6.ProtocolNumber
}

func (n *tunnelNet) close() {
	n.stack.Destroy()
	unix.Close(n.fd)
}

// Each datagram is one IP packet. The client owns the returned descriptor.
// Neither side opens a second Android TUN or binds a public SOCKS listener.
func newTunnelNet(addresses, servers string, mtu int) (*tunnelNet, int, error) {
	if mtu < 576 || mtu > 65535 {
		return nil, -1, errors.New("invalid OpenVPN MTU")
	}
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, -1, err
	}
	for _, fd := range fds {
		_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_SNDBUF, 512*1024)
	}
	n, err := attachTunnelNet(fds[0], addresses, servers, mtu)
	if err != nil {
		unix.Close(fds[1])
		return nil, -1, err
	}
	return n, fds[1], nil
}

func attachTunnelNet(fd int, addresses, servers string, mtu int) (*tunnelNet, error) {
	n := &tunnelNet{fd: fd, stack: stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4, icmp.NewProtocol6},
	})}
	ok := false
	defer func() {
		if !ok {
			n.close()
		}
	}()
	link, err := fdbased.New(&fdbased.Options{FDs: []int{n.fd}, MTU: uint32(mtu)})
	if err != nil {
		return nil, err
	}
	if e := n.stack.CreateNIC(1, link); e != nil {
		return nil, errors.New(e.String())
	}
	for _, value := range strings.Fields(addresses) {
		ip, err := netip.ParseAddr(value)
		if err != nil || ip.IsUnspecified() || ip.IsMulticast() {
			return nil, errors.New("invalid tunnel address")
		}
		a := tcpip.ProtocolAddress{Protocol: family(ip), AddressWithPrefix: tcpip.AddrFromSlice(ip.AsSlice()).WithPrefix()}
		if e := n.stack.AddProtocolAddress(1, a, stack.AddressProperties{}); e != nil {
			return nil, errors.New(e.String())
		}
		n.v4 = n.v4 || ip.Is4()
		n.v6 = n.v6 || ip.Is6()
	}
	if !n.v4 && !n.v6 {
		return nil, errors.New("missing OpenVPN address")
	}
	if n.v4 {
		n.stack.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: 1})
	}
	if n.v6 {
		n.stack.AddRoute(tcpip.Route{Destination: header.IPv6EmptySubnet, NIC: 1})
	}
	for _, value := range strings.Fields(servers) {
		ip, err := netip.ParseAddr(value)
		if err == nil && n.supports(ip) {
			n.resolvers = append(n.resolvers, ip)
		}
	}
	if len(n.resolvers) == 0 {
		// These are reached through the encrypted session, never through net.DefaultResolver.
		if n.v4 {
			n.resolvers = append(n.resolvers, netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("8.8.8.8"))
		}
		if n.v6 {
			n.resolvers = append(n.resolvers, netip.MustParseAddr("2606:4700:4700::1111"))
		}
	}
	ok = true
	return n, nil
}

func (n *tunnelNet) supports(ip netip.Addr) bool {
	return (ip.Is4() && n.v4) || (ip.Is6() && n.v6)
}

func (n *tunnelNet) dialIP(ctx context.Context, network string, ip netip.Addr, port uint16) (net.Conn, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if !n.supports(ip) || port == 0 {
		return nil, errors.New("no OpenVPN route")
	}
	addr := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFromSlice(ip.AsSlice()), Port: port}
	switch network {
	case "tcp":
		return gonet.DialContextTCP(ctx, n.stack, addr, family(ip))
	case "udp":
		return gonet.DialUDP(n.stack, nil, &addr, family(ip))
	default:
		return nil, errors.New("unsupported OpenVPN network")
	}
}

func (n *tunnelNet) resolve(ctx context.Context, host string) (netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Unmap(), nil
	}
	name := dns.Fqdn(host)
	if _, ok := dns.IsDomainName(name); !ok {
		return netip.Addr{}, errors.New("invalid tunnel destination")
	}
	for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA} {
		if (qtype == dns.TypeA && !n.v4) || (qtype == dns.TypeAAAA && !n.v6) {
			continue
		}
		q := new(dns.Msg).SetQuestion(name, qtype)
		for _, server := range n.resolvers {
			if ctx.Err() != nil {
				return netip.Addr{}, ctx.Err()
			}
			reply, err := n.lookup(ctx, server, "udp", q)
			if err == nil && reply.Truncated {
				reply, err = n.lookup(ctx, server, "tcp", q)
			}
			if err != nil || !reply.Response || reply.Truncated || reply.Rcode != dns.RcodeSuccess ||
				len(reply.Question) != 1 || !strings.EqualFold(name, reply.Question[0].Name) ||
				reply.Question[0].Qtype != qtype {
				continue
			}
			for _, rr := range reply.Answer {
				var address net.IP
				switch a := rr.(type) {
				case *dns.A:
					address = a.A
				case *dns.AAAA:
					address = a.AAAA
				}
				if ip, valid := netip.AddrFromSlice(address); valid && n.supports(ip.Unmap()) {
					return ip.Unmap(), nil
				}
			}
			break
		}
	}
	return netip.Addr{}, errors.New("in-tunnel name resolution failed")
}

func (n *tunnelNet) lookup(ctx context.Context, server netip.Addr, network string, q *dns.Msg) (*dns.Msg, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	c, err := n.dialIP(ctx, network, server, 53)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	client := &dns.Client{Net: network}
	r, _, err := client.ExchangeWithConnContext(ctx, q, &dns.Conn{Conn: c})
	return r, err
}
