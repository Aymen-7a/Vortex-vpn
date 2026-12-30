//go:build interop && linux && !android

package openvpn

import (
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/miekg/dns"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
)

// ServeTestInterface runs only in an OpenVPN 2.7 --dev-node unix: child.
// Echo and DNS exist exclusively on that server's virtual IP interface.
func ServeTestInterface() error {
	fd, err := strconv.Atoi(os.Getenv("TUNTAP_SOCKET_FD"))
	if err != nil {
		return err
	}
	server, err := newTunnel(fd, "10.77.0.1", "", 1500)
	if err != nil {
		return err
	}
	defer server.close()
	addr := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{10, 77, 0, 1}), Port: 7341}
	tcp, err := gonet.ListenTCP(server.stack, addr, ipv4.ProtocolNumber)
	if err != nil {
		return err
	}
	defer tcp.Close()
	udp, err := gonet.DialUDP(server.stack, &addr, nil, ipv4.ProtocolNumber)
	if err != nil {
		return err
	}
	defer udp.Close()
	addr.Port = 53
	ns, err := gonet.DialUDP(server.stack, &addr, nil, ipv4.ProtocolNumber)
	if err != nil {
		return err
	}
	defer ns.Close()
	if os.Getenv("VORTEX_INTEROP_HTTPS") == "1" {
		// Only the temporary server's virtual TUN can see this HTTPS service.
		pair, err := tls.LoadX509KeyPair("server.crt", "server.key")
		if err != nil {
			return err
		}
		addr.Port = 443
		https, err := gonet.ListenTCP(server.stack, addr, ipv4.ProtocolNumber)
		if err != nil {
			return err
		}
		defer https.Close()
		service := &http.Server{
			ReadHeaderTimeout: 5 * time.Second,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Host == "server.test" && r.URL.Path == "/generate_204" && r.Method == "GET" {
					w.WriteHeader(http.StatusNoContent)
					return
				}
				w.WriteHeader(http.StatusOK)
			}),
		}
		go service.Serve(tls.NewListener(https, &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}))
		defer service.Close()
	}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := udp.ReadFrom(buf)
			if err != nil {
				return
			}
			if _, err := udp.WriteTo(buf[:n], from); err != nil {
				return
			}
		}
	}()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := ns.ReadFrom(buf)
			if err != nil {
				return
			}
			var q dns.Msg
			if q.Unpack(buf[:n]) != nil || len(q.Question) != 1 {
				continue
			}
			reply := new(dns.Msg).SetReply(&q)
			name := q.Question[0].Name
			if (name == "echo.test." || name == "server.test.") && q.Question[0].Qtype == dns.TypeA {
				reply.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(10, 77, 0, 1)}}
			} else {
				reply.Rcode = dns.RcodeNameError
			}
			b, err := reply.Pack()
			if err == nil {
				_, _ = ns.WriteTo(b, from)
			}
		}
	}()
	for {
		c, err := tcp.Accept()
		if err != nil {
			return err
		}
		go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
	}
}
