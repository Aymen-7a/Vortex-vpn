package openvpn

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"time"

	"github.com/miekg/dns"
)

var errResolution = errors.New("OpenVPN: in-tunnel DNS failed")

// Never call a host resolver for a proxied destination, even when the VPN
// resolver is unreachable or the pushed options contain no usable addresses.
func (t *tunnel) resolve(ctx context.Context, network, host string) ([]netip.Addr, error) {
	v4 := t.v4 && !strings.HasSuffix(network, "6")
	v6 := t.v6 && !strings.HasSuffix(network, "4")
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		if addr.Zone() == "" && ((v4 && addr.Is4()) || (v6 && addr.Is6())) {
			return []netip.Addr{addr}, nil
		}
		return nil, errors.New("OpenVPN: address family unavailable")
	}
	name := dns.Fqdn(host)
	if _, ok := dns.IsDomainName(name); !ok {
		return nil, errResolution
	}
	for _, kind := range []uint16{dns.TypeA, dns.TypeAAAA} {
		if (kind == dns.TypeA && !v4) || (kind == dns.TypeAAAA && !v6) {
			continue
		}
		for _, ns := range t.resolvers {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if result := t.query(ctx, ns, name, kind); len(result) > 0 {
				return result, nil
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return nil, errResolution
}

// A packet sent immediately after CONNECTED can be lost while the far end
// brings up its routes. Retry DNS only. Never replay application data.
func (t *tunnel) query(ctx context.Context, server netip.Addr, name string, kind uint16) []netip.Addr {
	for attempt := 0; attempt < 3 && ctx.Err() == nil; attempt++ {
		tcp := attempt == 2
		timeout := 1500 * time.Millisecond
		if attempt == 0 {
			timeout = 750 * time.Millisecond
		}
		q := new(dns.Msg).SetQuestion(name, kind)
		q.SetEdns0(1232, false)
		answer, err := t.exchangeDNS(ctx, server, q, tcp, timeout)
		if err != nil {
			continue
		}
		if !answer.Response || answer.Rcode != dns.RcodeSuccess || len(answer.Question) != 1 ||
			answer.Question[0].Qclass != dns.ClassINET || answer.Question[0].Qtype != kind ||
			!strings.EqualFold(answer.Question[0].Name, name) {
			return nil
		}
		if answer.Truncated {
			if tcp {
				return nil
			}
			attempt = 1 // immediately retry the complete query over tunneled TCP
			continue
		}
		return resolvedIPs(answer.Answer, name, kind)
	}
	return nil
}

func (t *tunnel) exchangeDNS(ctx context.Context, server netip.Addr, q *dns.Msg, tcp bool, timeout time.Duration) (*dns.Msg, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := t.connect(ctx, tcp, server, 53)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	reply, _, err := new(dns.Client).ExchangeWithConnContext(ctx, q, &dns.Conn{Conn: conn})
	return reply, err
}

func resolvedIPs(records []dns.RR, name string, kind uint16) []netip.Addr {
	// Accept only the queried name or a target in its CNAME chain.
	for depth := 0; depth < 16; depth++ {
		var ips []netip.Addr
		var next string
		for _, rr := range records {
			if rr.Header().Class != dns.ClassINET || !strings.EqualFold(rr.Header().Name, name) {
				continue
			}
			switch r := rr.(type) {
			case *dns.CNAME:
				next = r.Target
			case *dns.A:
				if a, ok := netip.AddrFromSlice(r.A); kind == dns.TypeA && ok && a.Unmap().Is4() {
					ips = append(ips, a.Unmap())
				}
			case *dns.AAAA:
				if a, ok := netip.AddrFromSlice(r.AAAA); kind == dns.TypeAAAA && ok && a.Is6() && !a.Is4In6() {
					ips = append(ips, a)
				}
			}
		}
		if len(ips) > 0 || next == "" {
			return ips
		}
		name = next
	}
	return nil
}
