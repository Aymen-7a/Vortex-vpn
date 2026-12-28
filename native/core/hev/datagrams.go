package hev

import (
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"sync"

	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/features/stats"
)

// A SOCKS FWD_UDP connection carries datagrams of a single app socket, which
// can have multiple remote endpoints. Never expose the local framing to Xray.
type datagrams struct {
	net.Conn
	src             netip.AddrPort
	dst             xnet.Destination
	firstLen        int
	readMu, writeMu sync.Mutex
	up, down        stats.Counter
}

func (d *datagrams) RemoteAddr() net.Addr { return net.UDPAddrFromAddrPort(d.src) }
func (d *datagrams) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: d.dst.Address.IP(), Port: int(d.dst.Port)}
}
func (d *datagrams) SetTrafficCounters(up, down stats.Counter) { d.up = up; d.down = down }

func readHeader(r io.Reader) (netip.AddrPort, xnet.Destination, int, error) {
	var hdr [4]byte
	var zero xnet.Destination
	var noSource netip.AddrPort
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return noSource, zero, 0, err
	}
	n := int(binary.BigEndian.Uint16(hdr[:2]))
	if n > 65527 || !(hdr[3] == doubleIPv4 && hdr[2] == 16 || hdr[3] == doubleIPv6 && hdr[2] == 40) {
		return noSource, zero, 0, errProtocol
	}
	src, dst, err := readPair(r, hdr[3])
	if err != nil {
		return noSource, zero, 0, err
	}
	return src, xnet.UDPDestination(xnet.IPAddress(dst.Addr().AsSlice()), xnet.Port(dst.Port())), n, nil
}

func newDatagrams(c net.Conn) (net.Conn, xnet.Destination, error) {
	src, dst, n, err := readHeader(c)
	if err != nil {
		return nil, xnet.Destination{}, err
	}
	return &datagrams{Conn: c, src: src, dst: dst, firstLen: n}, dst, nil
}

func (d *datagrams) ReadMultiBuffer() (buf.MultiBuffer, error) {
	d.readMu.Lock()
	defer d.readMu.Unlock()
	dst, n := d.dst, d.firstLen
	if n < 0 {
		var src netip.AddrPort
		var err error
		src, dst, n, err = readHeader(d.Conn)
		if err != nil {
			return nil, err
		}
		if src != d.src {
			return nil, errProtocol
		}
	}
	d.firstLen = -1
	packet := buf.NewWithSize(int32(n))
	if _, err := io.ReadFull(d.Conn, packet.Extend(int32(n))); err != nil {
		packet.Release()
		return nil, err
	}
	packet.UDP = &dst
	if d.up != nil {
		d.up.Add(int64(n))
	}
	return buf.MultiBuffer{packet}, nil
}

func (d *datagrams) Read(p []byte) (int, error) {
	mb, err := d.ReadMultiBuffer()
	if err != nil {
		return 0, err
	}
	defer buf.ReleaseMulti(mb)
	if len(p) < int(mb[0].Len()) {
		return 0, io.ErrShortBuffer
	}
	return copy(p, mb[0].Bytes()), nil
}

func (d *datagrams) WriteMultiBuffer(mb buf.MultiBuffer) error {
	defer buf.ReleaseMulti(mb)
	for _, p := range mb {
		dst := d.dst
		if p.UDP != nil && !p.UDP.Address.Family().IsDomain() {
			dst = *p.UDP
		}
		if _, err := d.writeTo(p.Bytes(), dst); err != nil {
			return err
		}
	}
	return nil
}
func (d *datagrams) Write(p []byte) (int, error) { return d.writeTo(p, d.dst) }

func (d *datagrams) writeTo(p []byte, remote xnet.Destination) (int, error) {
	// The pinned HEV client allocates 8192 bytes + address space for replies.
	// A larger datagram must not corrupt framing for all following replies.
	if len(p) > buf.Size {
		return 0, io.ErrShortBuffer
	}
	ip := remote.Address.IP()
	typ := byte(4)
	if v4 := ip.To4(); v4 != nil {
		ip = v4
		typ = 1
	}
	var head [22]byte
	n := 6 + len(ip)
	if n != 10 && n != 22 {
		return 0, errProtocol
	}
	binary.BigEndian.PutUint16(head[:], uint16(len(p)))
	head[2], head[3] = byte(n), typ
	copy(head[4:], ip)
	binary.BigEndian.PutUint16(head[n-2:], uint16(remote.Port))
	frames := net.Buffers{head[:n], p}
	d.writeMu.Lock()
	defer d.writeMu.Unlock()
	if _, err := frames.WriteTo(d.Conn); err != nil {
		return 0, err
	}
	if d.down != nil {
		d.down.Add(int64(len(p)))
	}
	return len(p), nil
}
