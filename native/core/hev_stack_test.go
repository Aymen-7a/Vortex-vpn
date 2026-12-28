//go:build linux && !android && vortex_hev

package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Linux datagram socket pairs preserve the same packet boundaries as the
// Android TUN descriptor. No root privileges or host routes are needed.
type packetTun struct {
	t        *testing.T
	fd       int
	from, to netip.AddrPort
}

func (p packetTun) send(protocol byte, payload []byte, seq, ack uint32, flags byte) {
	p.t.Helper()
	src, dst := p.from.Addr().AsSlice(), p.to.Addr().AsSlice()
	off, headerSize := 20, 8
	if len(src) == 16 {
		off = 40
	}
	if protocol == 6 {
		headerSize = 20
	}
	packet := make([]byte, off+headerSize+len(payload))
	be := binary.BigEndian
	if off == 20 {
		packet[0], packet[8], packet[9] = 0x45, 64, protocol
		be.PutUint16(packet[2:], uint16(len(packet)))
		copy(packet[12:], src)
		copy(packet[16:], dst)
		be.PutUint16(packet[10:], packetSum(packet[:20]))
	} else {
		packet[0], packet[6], packet[7] = 0x60, protocol, 64
		be.PutUint16(packet[4:], uint16(len(packet)-40))
		copy(packet[8:], src)
		copy(packet[24:], dst)
	}
	data := packet[off:]
	be.PutUint16(data, p.from.Port())
	be.PutUint16(data[2:], p.to.Port())
	sumAt := 6
	if protocol == 6 {
		be.PutUint32(data[4:], seq)
		be.PutUint32(data[8:], ack)
		data[12], data[13], data[14], data[15] = 0x50, flags, 0xff, 0xff
		sumAt = 16
	} else {
		be.PutUint16(data[4:], uint16(len(data)))
	}
	copy(data[headerSize:], payload)
	pseudo := []byte{0, protocol, byte(len(data) >> 8), byte(len(data))}
	be.PutUint16(data[sumAt:], packetSum(src, dst, pseudo, data))
	if n, err := unix.Write(p.fd, packet); err != nil || n != len(packet) {
		p.t.Fatalf("TUN write %d: %v", n, err)
	}
}

func packetSum(parts ...[]byte) uint16 {
	var n uint32
	for _, part := range parts {
		for len(part) > 1 {
			n += uint32(binary.BigEndian.Uint16(part))
			part = part[2:]
		}
		if len(part) > 0 {
			n += uint32(part[0]) << 8
		}
	}
	for n > 65535 {
		n = (n & 65535) + (n >> 16)
	}
	return ^uint16(n)
}

func (p packetTun) reply(proto byte) []byte {
	p.t.Helper()
	packet := make([]byte, 8192)
	for i := 0; i < 32; i++ {
		n, err := unix.Read(p.fd, packet)
		if err == unix.EINTR {
			continue
		}
		if err != nil || n < 28 {
			p.t.Fatalf("TUN read (%d) protocol %d: %v", n, proto, err)
		}
		off, idx, src := 20, 9, 12
		if packet[0]>>4 == 6 {
			off, idx, src = 40, 6, 8
		}
		if n < off+8 || packet[idx] != proto {
			continue
		}
		data := packet[off:n]
		if binary.BigEndian.Uint16(data[2:]) != p.from.Port() {
			continue
		}
		if !bytes.Equal(packet[src:off], append(p.to.Addr().AsSlice(), p.from.Addr().AsSlice()...)) || binary.BigEndian.Uint16(data) != p.to.Port() {
			p.t.Fatal("reply changed IP or port")
		}
		return data
	}
	p.t.Fatal("missing packet")
	return nil
}

func startConfiguredCore(t *testing.T, config string) int {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { vortexcoreStop(); unix.Close(fds[0]); unix.Close(fds[1]) })
	if err = unix.SetsockoptTimeval(fds[1], unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 5}); err != nil {
		t.Fatal(err)
	}
	if err = vortexcoreStart(strings.NewReader(config), fds[0]); err != nil {
		t.Fatal(err)
	}
	return fds[1]
}

func startPacketCore(t *testing.T, echo net.Addr) int {
	t.Helper()
	// HEV reserves loopback for its own lwIP interfaces. Model an actual app
	// packet to a documentation address, with a strictly local test outbound.
	config := fmt.Sprintf(`{
  "stats":{},"policy":{"system":{"statsInboundUplink":true,"statsInboundDownlink":true}},
  "inbounds":[{"tag":"tun-in","port":18964,"listen":"127.0.0.1","protocol":"tun","settings":{"name":"xray0","MTU":1400}}],
  "outbounds":[{"tag":"deny","protocol":"blackhole"},{"tag":"echo","protocol":"freedom","settings":{"redirect":%q}}],
  "routing":{"rules":[{"type":"field","inboundTag":["tun-in"],"source":["10.77.0.2/32","2001:db8::2/128"],"ip":["192.0.2.1/32","2001:db8::1/128"],"outboundTag":"echo"}]}
 }`, echo.String())
	return startConfiguredCore(t, config)
}

// This same route is exercised with the installed Android library and an IPC
// descriptor. The answer is local to Xray. No physical network is involved.
func TestHevStaticDns(t *testing.T) {
	fd := startConfiguredCore(t, `{
 "stats":{},"policy":{"system":{"statsInboundUplink":true,"statsInboundDownlink":true}},
 "dns":{"hosts":{"full:hev.test":"192.0.2.7"},"servers":["127.0.0.1"]},
 "inbounds":[{"tag":"tun-in","port":18964,"listen":"127.0.0.1","protocol":"tun","settings":{"name":"xray0","MTU":1400}}],
 "outbounds":[{"tag":"deny","protocol":"blackhole"},{"tag":"resolver","protocol":"dns"}],
 "routing":{"rules":[{"type":"field","inboundTag":["tun-in"],"source":["10.77.0.2/32"],"ip":["192.0.2.1/32"],"network":"udp","port":"53","outboundTag":"resolver"}]}
}`)
	p := packetTun{t, fd, netip.MustParseAddrPort("10.77.0.2:50113"), netip.MustParseAddrPort("192.0.2.1:53")}
	query := []byte{1, 2, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 3, 'h', 'e', 'v', 4, 't', 'e', 's', 't', 0, 0, 1, 0, 1}
	var downloaded int64
	for i := 1; i <= 2; i++ {
		query[1] = byte(i)
		p.send(17, query, 0, 0, 0)
		answer := p.reply(17)[8:]
		if len(answer) < 28 || !bytes.Equal(query[:2], answer[:2]) || answer[2]&0x80 == 0 || !bytes.HasSuffix(answer, []byte{192, 0, 2, 7}) {
			t.Fatal("missing local DNS answer")
		}
		downloaded += int64(len(answer))
	}
	if up, down, vu, vd, ok := trafficStats(); !ok || up != int64(2*len(query)) || down != downloaded || vu != 0 || vd != 0 {
		t.Fatalf("DNS counters %d/%d, verifier %d/%d", up, down, vu, vd)
	}
}

func checkTunTraffic(t *testing.T, total int64) {
	t.Helper()
	var up, down, vu, vd int64
	for i := 0; i < 100; i++ {
		var ok bool
		up, down, vu, vd, ok = trafficStats()
		if ok && up == total && down == total && vu == 0 && vd == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("tun counters %d/%d, verifier %d/%d want %d/%d", up, down, vu, vd, total, total)
}

func TestHevUdpTunnel(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		t.Run(fmt.Sprintf("IPv6=%t", v6), func(t *testing.T) {
			network, addr, src := "udp4", "127.0.0.1:0", "10.77.0.2:50113"
			if v6 {
				network, addr, src = "udp6", "[::1]:0", "[2001:db8::2]:50113"
			}
			sock, err := net.ListenPacket(network, addr)
			if err != nil {
				t.Fatal(err)
			}
			defer sock.Close()
			go func() {
				b := make([]byte, 8192)
				for {
					n, a, err := sock.ReadFrom(b)
					if err != nil {
						return
					}
					if _, err = sock.WriteTo(b[:n], a); err != nil {
						return
					}
				}
			}()
			target := "192.0.2.1:9053"
			if v6 {
				target = "[2001:db8::1]:9053"
			}
			p := packetTun{t, startPacketCore(t, sock.LocalAddr()), netip.MustParseAddrPort(src), netip.MustParseAddrPort(target)}
			var total int64
			for i, n := range []int{1, 35, 1024, 1337, 1280, 17} {
				data := bytes.Repeat([]byte{byte(i + 1)}, n)
				p.send(17, data, 0, 0, 0)
				if !bytes.Equal(p.reply(17)[8:], data) {
					t.Fatal("UDP payload changed")
				}
				total += int64(n)
			}
			checkTunTraffic(t, total)
		})
	}
}

func TestHevTcpTunnel(t *testing.T) {
	t.Run("IPv4", func(t *testing.T) {
		testHevTCP(t, "tcp4", "127.0.0.1:0", "10.77.0.2:50215", "192.0.2.1:443")
	})
	t.Run("IPv6", func(t *testing.T) {
		testHevTCP(t, "tcp6", "[::1]:0", "[2001:db8::2]:50215", "[2001:db8::1]:443")
	})
}

func testHevTCP(t *testing.T, network, local, source, target string) {
	l, err := net.Listen(network, local)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		c, e := l.Accept()
		if e != nil {
			return
		}
		defer c.Close()
		_, _ = io.Copy(c, c)
	}()
	p := packetTun{t, startPacketCore(t, l.Addr()), netip.MustParseAddrPort(source), netip.MustParseAddrPort(target)}
	p.send(6, nil, 123, 0, 2)
	syn := p.reply(6)
	if len(syn) < 20 || syn[13]&0x12 != 0x12 || binary.BigEndian.Uint32(syn[8:]) != 124 {
		t.Fatal("missing SYN-ACK")
	}
	seq, ack := uint32(124), binary.BigEndian.Uint32(syn[4:])+1
	p.send(6, nil, seq, ack, 16)
	start := time.Now()
	for i := 0; i < 128; i++ {
		data := bytes.Repeat([]byte{byte(i)}, 1024)
		p.send(6, data, seq, ack, 24)
		seq += uint32(len(data))
		for len(data) > 0 {
			reply := p.reply(6)
			if len(reply) < 20 || reply[13]&5 != 0 {
				t.Fatal("unexpected TCP close")
			}
			got := reply[4*int(reply[12]>>4):]
			if len(got) == 0 {
				continue
			}
			if binary.BigEndian.Uint32(reply[4:]) != ack || !bytes.HasPrefix(data, got) {
				t.Fatal("TCP bytes or sequence changed")
			}
			ack += uint32(len(got))
			data = data[len(got):]
			p.send(6, nil, seq, ack, 16)
		}
	}
	checkTunTraffic(t, 128*1024)
	t.Logf("128 loopback exchanges in %v", time.Since(start))
	p.send(6, nil, seq, ack, 17)
}
