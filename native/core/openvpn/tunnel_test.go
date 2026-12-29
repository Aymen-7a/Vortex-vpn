//go:build !android

package openvpn

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
)

func pairedTunnels(t *testing.T) (*tunnel, *tunnel) {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	a, err := newTunnel(fds[0], "10.77.0.2,fd22::2", "10.77.0.1", 1400)
	if err != nil {
		unix.Close(fds[1])
		t.Fatal(err)
	}
	t.Cleanup(a.close)
	b, err := newTunnel(fds[1], "10.77.0.1,fd22::1", "10.77.0.2", 1400)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.close)
	return a, b
}

func TestDNSLossAndTruncationUseOnlyVirtualInterface(t *testing.T) {
	client, server := pairedTunnels(t)
	addr := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{10, 77, 0, 1}), Port: 53}
	udp, err := gonet.DialUDP(server.stack, &addr, nil, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	tcp, err := gonet.ListenTCP(server.stack, addr, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	var packets atomic.Int32
	go func() {
		b := make([]byte, 1500)
		for {
			n, from, err := udp.ReadFrom(b)
			if err != nil {
				return
			}
			if packets.Add(1) == 1 {
				continue
			}
			var q dns.Msg
			if q.Unpack(b[:n]) != nil {
				return
			}
			reply := new(dns.Msg).SetReply(&q)
			reply.Truncated = true
			data, err := reply.Pack()
			if err != nil {
				return
			}
			_, _ = udp.WriteTo(data, from)
		}
	}()
	go func() {
		c, err := tcp.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		handler := &dns.Conn{Conn: c}
		q, err := handler.ReadMsg()
		if err != nil {
			return
		}
		answer := new(dns.Msg).SetReply(q)
		for _, raw := range []string{"unrelated.test. 1 IN A 192.0.2.10", "target.test. 1 IN A 10.77.0.1", "echo.test. 1 IN CNAME target.test."} {
			rr, err := dns.NewRR(raw)
			if err != nil {
				return
			}
			answer.Answer = append(answer.Answer, rr)
		}
		_ = handler.WriteMsg(answer)
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	ips, err := client.resolve(ctx, "tcp4", "echo.test")
	if err != nil || len(ips) != 1 || ips[0].String() != "10.77.0.1" || packets.Load() != 2 {
		t.Fatalf("expected one UDP retry, then TCP for TC=1: %v %v, UDP=%d", ips, err, packets.Load())
	}
}

// Signal when a lookup has reached the wait for the in-flight response.
type dnsWaiterContext struct {
	context.Context
	waiting chan struct{}
}

func (c dnsWaiterContext) Done() <-chan struct{} {
	select {
	case c.waiting <- struct{}{}:
	default:
	}
	return c.Context.Done()
}

func TestOpenVPNConcurrentTunnelDNSAndTTL(t *testing.T) {
	client, server := pairedTunnels(t)
	addr := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{10, 77, 0, 1}), Port: 53}
	ns, err := gonet.DialUDP(server.stack, &addr, nil, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer ns.Close()
	var packets atomic.Int32
	started, allow := make(chan struct{}), make(chan struct{})
	zeroStarted, zeroAllow := make(chan struct{}), make(chan struct{})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	go func() {
		b := make([]byte, 1500)
		for {
			n, from, err := ns.ReadFrom(b)
			if err != nil {
				return
			}
			q := new(dns.Msg)
			if q.Unpack(b[:n]) != nil || len(q.Question) != 1 {
				return
			}
			count := packets.Add(1)
			if count == 4 {
				close(zeroStarted)
				select {
				case <-zeroAllow:
				case <-ctx.Done():
					return
				}
			}
			if count == 1 {
				close(started)
				select {
				case <-allow:
				case <-ctx.Done():
					return
				}
			}
			reply := new(dns.Msg).SetReply(q)
			var ttl uint32 = 3600
			if count > 1 {
				ttl = 0
			}
			reply.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl}, A: net.IPv4(192, 0, 2, byte(count))}}
			msg, err := reply.Pack()
			if err != nil {
				return
			}
			if _, err = ns.WriteTo(msg, from); err != nil {
				return
			}
		}
	}()
	const count = 24
	results := make(chan bool, count)
	for i := 0; i < count; i++ {
		go func() {
			a, e := client.resolve(ctx, "tcp4", "Echo.test")
			results <- e == nil && len(a) == 1 && a[0] == netip.MustParseAddr("192.0.2.1")
		}()
	}
	select {
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	case <-started:
	}
	canceled, stop := context.WithCancel(ctx)
	stop()
	if _, err = client.resolve(canceled, "tcp4", "echo.test."); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	close(allow)
	for i := 0; i < count; i++ {
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case ok := <-results:
			if !ok {
				t.Fatal("lookup failed")
			}
		}
	}
	if _, err = client.resolve(ctx, "udp4", "ECHO.TEST."); err != nil || packets.Load() != 1 {
		t.Fatal("duplicate resolution", packets.Load(), err)
	}
	key := dnsKey{"echo.test.", dns.TypeA}
	client.dns.mu.Lock()
	entry := client.dns.records[key]
	if entry == nil || time.Until(entry.expiry) > time.Minute || !entry.expiry.After(time.Now()) {
		client.dns.mu.Unlock()
		t.Fatal("invalid DNS cache lifetime")
	}
	entry.expiry = time.Now().Add(-time.Second)
	client.dns.mu.Unlock()
	for i := 2; i <= 3; i++ {
		a, e := client.resolve(ctx, "tcp4", "echo.test")
		if e != nil || len(a) != 1 || a[0].As4()[3] != byte(i) || packets.Load() != int32(i) {
			t.Fatal("expired or zero TTL entry reused")
		}
	}
	// A zero-TTL answer belongs to this transaction, including its waiter.
	// An unrelated later lookup must ask the resolver again.
	lookup := func(c context.Context) {
		a, e := client.resolve(c, "tcp4", "echo.test")
		results <- e == nil && len(a) == 1 && a[0] == netip.MustParseAddr("192.0.2.4")
	}
	go lookup(ctx)
	select {
	case <-zeroStarted:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	waiting := make(chan struct{}, 1)
	go lookup(dnsWaiterContext{ctx, waiting})
	select {
	case <-waiting:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	close(zeroAllow)
	for range 2 {
		select {
		case ok := <-results:
			if !ok {
				t.Fatal("concurrent zero-TTL answer lost")
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	a, e := client.resolve(ctx, "udp4", "echo.test")
	if e != nil || len(a) != 1 || a[0].As4()[3] != 5 || packets.Load() != 5 {
		t.Fatal("zero-TTL result escaped the original transaction")
	}
}

func TestVirtualTunnelAddressFamiliesAndCancellation(t *testing.T) {
	client, server := pairedTunnels(t)
	t.Run("slow IPv4 stays inside VPN and does not starve IPv6", func(t *testing.T) {
		v6 := netip.MustParseAddr("fd22::1")
		endpoint := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFromSlice(v6.AsSlice()), Port: 7341}
		listener, err := gonet.ListenTCP(server.stack, endpoint, ipv6.ProtocolNumber)
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		expiry := time.Now().Add(time.Minute)
		client.dns.records = map[dnsKey]*dnsEntry{
			{"dual.test.", dns.TypeA}:    {ips: []netip.Addr{netip.MustParseAddr("10.77.0.77")}, expiry: expiry},
			{"dual.test.", dns.TypeAAAA}: {ips: []netip.Addr{v6}, expiry: expiry},
		}
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		conn, err := client.dial(ctx, "tcp", "dual.test:7341")
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if got := conn.RemoteAddr().String(); got != "[fd22::1]:7341" {
			t.Fatalf("unexpected route %s", got)
		}
	})
	for _, tc := range []struct {
		network, host string
		ok            bool
	}{
		{"tcp4", "10.77.0.1", true}, {"tcp4", "fd22::1", false}, {"tcp6", "fd22::1", true}, {"udp6", "10.77.0.1", false},
	} {
		ips, err := client.resolve(t.Context(), tc.network, tc.host)
		if (err == nil) != tc.ok || tc.ok && ips[0].String() != tc.host {
			t.Fatalf("unexpected %s result", tc.network)
		}
	}
	addr := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{10, 77, 0, 1}), Port: 53}
	listener, err := gonet.DialUDP(server.stack, &addr, nil, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := client.resolve(ctx, "tcp4", "echo.test"); done <- err }()
	listener.SetReadDeadline(time.Now().Add(time.Second))
	if _, _, err := listener.ReadFrom(make([]byte, 1500)); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected cancellation, got %v", err)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("DNS lookup continued after cancellation")
	}
	client.resolvers = nil
	if _, err := client.resolve(t.Context(), "tcp", "localhost"); !errors.Is(err, errResolution) {
		t.Fatal("used device DNS")
	}

	rr, _ := dns.NewRR("a.test. 1 IN CNAME a.test.")
	if len(resolvedIPs([]dns.RR{rr}, "a.test.", dns.TypeA)) != 0 {
		t.Fatal("CNAME loop accepted")
	}
}

func TestClientRefusesInvalidEndpointAndUnprotectedDial(t *testing.T) {
	cfg := Config{Profile: "client", Host: "127.0.0.1", Port: 443, Proto: "tcp"}
	if _, err := New(cfg, nil, nil); err == nil {
		t.Fatal("unprotected transport accepted")
	}
	for _, endpoint := range []string{"upstream.test", "0.0.0.0", "ff02::1", "::1%scope"} {
		cfg.Host = endpoint
		if _, err := New(cfg, func(int) bool { return true }, nil); err == nil {
			t.Fatal("unexpected physical endpoint")
		}
	}
	cfg.Host = "192.0.2.1"
	cfg.Wrapped = true
	if _, err := New(cfg, nil, nil); err == nil {
		t.Fatal("non-local wrapped socket accepted")
	}
	cfg.Host = "127.0.0.1"
	cfg.Proto = "udp"
	if _, err := New(cfg, nil, nil); err == nil {
		t.Fatal("UDP accepted a TCP layer")
	}
	cfg.Proto = "tcp"
	c, err := New(cfg, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	c.transition("CONNECTED")
	if _, err := c.DialContext(t.Context(), "tcp", net.JoinHostPort(netip.IPv4Unspecified().String(), "443")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("closed client resumed: %v", err)
	}
}
