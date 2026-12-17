//go:build openvpn && cgo && !android

package openvpn

import (
	"context"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// Local-only resolver with private synthetic name, real OpenVPN 2.7/3 peers.
func orderedLoopbackDNS(t *testing.T, firstGood bool) *net.Resolver {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		msg := new(dns.Msg).SetReply(q)
		if len(q.Question) != 1 || q.Question[0].Name != "vpn.fixture.test." {
			msg.Rcode = dns.RcodeNameError
		} else if q.Question[0].Qtype == dns.TypeA {
			ips := []byte{2, 1}
			if firstGood {
				ips = []byte{1, 2}
			}
			for _, host := range ips {
				msg.Answer = append(msg.Answer, &dns.A{Hdr: dns.RR_Header{Name: "vpn.fixture.test.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 5}, A: net.IPv4(127, 0, 0, host)})
			}
		}
		_ = w.WriteMsg(msg)
	})}
	go func() { _ = server.ActivateAndServe() }()
	t.Cleanup(func() { _ = server.Shutdown(); _ = pc.Close() })
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "udp4", pc.LocalAddr().String())
	}}
}

// Do not run these cases in parallel: the host test temporarily redirects
// Go's endpoint resolver to the loopback DNS fixture, then restores it.
func TestOpenVPNEndpointFallback(t *testing.T) {
	for _, transport := range []string{"tcp", "udp"} {
		t.Run(transport, func(t *testing.T) {
			profile := localServer(t, transport)
			profile.Host = "vpn.fixture.test"
			profile.Profile = strings.Replace(profile.Profile, "remote 127.0.0.1 ", "remote "+profile.Host+" ", 1)
			profile.Profile = strings.Replace(profile.Profile, "remote-cert-tls server", "remote-cert-tls server\nverify-x509-name peer.test name", 1)
			for _, item := range []struct {
				name      string
				firstGood bool
				failure   string
			}{
				{"live-first", true, ""},
				{"unavailable-first", false, ""},
				{"reject-credential", true, "credential"},
				{"reject-certificate", true, "certificate"},
				{"reject-peer-name", true, "identity"},
			} {
				t.Run(item.name, func(t *testing.T) {
					cfg := profile
					if item.failure == "credential" {
						cfg.Password += "-fixture-mismatch"
					}
					if item.failure == "certificate" {
						otherCA, _, _ := certificates(t)
						before, _, found := strings.Cut(cfg.Profile, "<ca>")
						if !found {
							t.Fatal("missing test CA")
						}
						cfg.Profile = before + "<ca>\n" + string(otherCA) + "</ca>\n"
					}
					if item.failure == "identity" {
						cfg.Profile = strings.Replace(cfg.Profile, "verify-x509-name peer.test name", "verify-x509-name incorrect.test name", 1)
					}
					saved := net.DefaultResolver
					net.DefaultResolver = orderedLoopbackDNS(t, item.firstGood)
					defer func() { net.DefaultResolver = saved }()
					ctx, cancel := context.WithTimeout(context.Background(), 32*time.Second)
					defer cancel()
					ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", cfg.Host)
					if err != nil || len(ips) != 2 || (ips[0].String() == "127.0.0.1") != item.firstGood {
						t.Fatal("unexpected loopback DNS order")
					}
					var count atomic.Int32
					c, err := New(cfg, func(uintptr) bool { count.Add(1); return true })
					if err != nil {
						t.Fatal(err)
					}
					defer c.Close()
					start := time.Now()
					_, err = c.wait(ctx)
					t.Logf("ready=%v protected sockets=%d elapsed=%s", err == nil, count.Load(), time.Since(start).Round(time.Millisecond))
					if ctx.Err() != nil {
						t.Fatal("fixture timed out")
					}
					if item.failure != "" {
						if err == nil || count.Load() != 1 {
							t.Fatal("must stop after rejection without trying another address")
						}
						return
					}
					if err != nil {
						t.Fatal("expected an authenticated session")
					}
					if item.firstGood && count.Load() != 1 || !item.firstGood && count.Load() != 2 {
						t.Fatal("wrong number of outer sockets")
					}
					exchange(t, c, "tcp")
					exchange(t, c, "udp")
				})
			}
		})
	}
}
