//go:build !android

package hev

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
)

type fakeConn struct {
	net.Conn
	input  *bytes.Reader
	output bytes.Buffer
}

func (c *fakeConn) Read(p []byte) (int, error)  { return c.input.Read(p) }
func (c *fakeConn) Write(p []byte) (int, error) { return c.output.Write(p) }

func TestHevSessionAuthentication(t *testing.T) {
	b, err := listen(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer b.close()
	other, err := listen(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer other.close()
	for _, token := range []string{b.token, other.token} {
		hdr := append([]byte{5, 1, 2, 1, 6, 'v', 'o', 'r', 't', 'e', 'x', byte(len(token))}, token...)
		c := &fakeConn{input: bytes.NewReader(hdr)}
		err = b.authenticate(c)
		if token == b.token {
			if err != nil || !bytes.Equal(c.output.Bytes(), []byte{5, 2, 1, 0}) {
				t.Fatal("session authentication failed")
			}
		} else if !errors.Is(err, errProtocol) || c.output.Len() != 2 {
			t.Fatal("previous session accepted")
		}
	}
	if err = b.authenticate(&fakeConn{input: bytes.NewReader([]byte{5, 1, 0})}); !errors.Is(err, errProtocol) {
		t.Fatal("authenticated local connection required")
	}
}

func packet(source, dest byte, port uint16, body []byte) []byte {
	p := []byte{0, 0, 16, doubleIPv4, 10, 0, 0, source, 0xC0, 0x01, 192, 0, 2, dest, 0, 0}
	binary.BigEndian.PutUint16(p[:], uint16(len(body)))
	binary.BigEndian.PutUint16(p[14:], port)
	return append(p, body...)
}

func TestHevDatagramBoundaries(t *testing.T) {
	p1 := packet(2, 1, 53, []byte("first"))
	p2 := packet(2, 2, 443, bytes.Repeat([]byte{67}, buf.Size))
	p3 := packet(3, 3, 443, []byte("other"))
	c := &fakeConn{input: bytes.NewReader(bytes.Join([][]byte{p1, p2, p3}, nil))}
	s, dst, err := newDatagrams(c)
	if err != nil || dst.NetAddr() != "192.0.2.1:53" {
		t.Fatal("destination missing", err)
	}
	d := s.(*datagrams)
	if d.RemoteAddr().String() != "10.0.0.2:49153" {
		t.Fatal("source missing")
	}
	for i, p := range [][]byte{p1, p2} {
		mb, err := d.ReadMultiBuffer()
		if err != nil || len(mb) != 1 || !bytes.Equal(mb[0].Bytes(), p[16:]) || mb[0].UDP == nil ||
			mb[0].UDP.NetAddr() != []string{"192.0.2.1:53", "192.0.2.2:443"}[i] {
			t.Fatal("datagram read changed", i, err)
		}
		c.output.Reset()
		if err = d.WriteMultiBuffer(mb); err != nil {
			t.Fatal(err)
		}
		want := append([]byte{p[0], p[1], 10, 1}, p[10:]...)
		if !bytes.Equal(c.output.Bytes(), want) {
			t.Fatal("reply destination or length changed")
		}
	}
	if _, err = d.ReadMultiBuffer(); !errors.Is(err, errProtocol) {
		t.Fatal("unexpected source change")
	}
	c.output.Reset()
	if _, err = d.Write(make([]byte, buf.Size+1)); !errors.Is(err, io.ErrShortBuffer) || c.output.Len() != 0 {
		t.Fatal("oversized reply split or truncated")
	}
	if n, err := d.Write([]byte("next")); n != 4 || err != nil || c.output.Len() != 14 {
		t.Fatal("lost framing after rejected reply")
	}
}

func TestHevFrameValidation(t *testing.T) {
	p := packet(2, 1, 53, []byte("test"))
	for _, bad := range [][]byte{p[:3], p[:15], {0, 1, 16, doubleIPv6}, {0, 1, 40, doubleIPv4}, {0, 1, 16, 1}, packet(2, 1, 0, nil)} {
		if _, _, _, err := readHeader(bytes.NewReader(bad)); err == nil {
			t.Fatal("invalid header accepted")
		}
	}
	conn, _, err := newDatagrams(&fakeConn{input: bytes.NewReader(p[:len(p)-1])})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = conn.Read(make([]byte, 8)); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal("truncated UDP payload accepted")
	}
	if _, _, err = newDatagrams(&fakeConn{input: bytes.NewReader(nil)}); err == nil {
		t.Fatal("missing address pair accepted")
	}
}

type invalidDispatch struct{ called chan struct{} }

func (h invalidDispatch) HandleConnection(net.Conn, xnet.Destination) { h.called <- struct{}{} }

func TestHevCloseInterruptsPendingHandshake(t *testing.T) {
	h := invalidDispatch{make(chan struct{}, 1)}
	b, err := listen(h)
	if err != nil {
		t.Fatal(err)
	}
	defer b.close()
	done := make(chan error, 1)
	go func() { done <- b.serve() }()
	c, err := net.DialTimeout("tcp4", b.listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err = c.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err = c.Write([]byte{5, 1, 2}); err != nil {
		t.Fatal(err)
	}
	var answer [2]byte
	if _, err = io.ReadFull(c, answer[:]); err != nil || answer != [2]byte{5, 2} {
		t.Fatal("negotiation failed", err)
	}
	b.close()
	select {
	case <-time.After(2 * time.Second):
		t.Fatal("relay still listening")
	case err = <-done:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatal(err)
		}
	}
	if _, err = c.Read(answer[:]); err == nil {
		t.Fatal("client still active")
	} else if e, ok := err.(net.Error); ok && e.Timeout() {
		t.Fatal("close waited on deadline")
	}
	if len(h.called) > 0 {
		t.Fatal("unverified client dispatched")
	}
}
