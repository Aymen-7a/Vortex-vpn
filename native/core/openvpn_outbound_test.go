//go:build !android

package main

import (
	"context"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

type memoryDialer struct{ net.Conn }

func (d memoryDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	return d.Conn, nil
}

type busyDownlink struct {
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (w *busyDownlink) WriteMultiBuffer(mb buf.MultiBuffer) error {
	defer buf.ReleaseMulti(mb)
	close(w.started)
	<-w.release
	return io.ErrClosedPipe
}

func (w *busyDownlink) Interrupt() { w.once.Do(func() { close(w.release) }) }

// Simulate a full Xray output pipe during a network change. Closing only the
// upstream connection does not wake a writer already blocked in the pipe.
func TestOpenVPNStopInterruptsFullDownlink(t *testing.T) {
	for _, network := range []xnet.Network{xnet.Network_TCP, xnet.Network_UDP} {
		t.Run(network.String(), func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			target := xnet.Destination{Network: network, Address: xnet.DomainAddress("echo.test"), Port: 7341}
			ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{Target: target}})
			read, write := pipe.New()
			defer read.Interrupt()
			out := &busyDownlink{started: make(chan struct{}), release: make(chan struct{})}
			defer out.Interrupt()
			a, b := net.Pipe()
			defer b.Close()
			defer a.Close()
			h := vpnOutbound{memoryDialer{a}}
			done := make(chan struct{})
			go func() {
				defer close(done)
				_ = h.Process(ctx, &transport.Link{Reader: read, Writer: out}, nil)
			}()
			go func() { _, _ = io.Copy(b, b) }()
			m := buf.New()
			_, _ = m.Write([]byte("exchange"))
			if err := write.WriteMultiBuffer(buf.MultiBuffer{m}); err != nil {
				t.Fatal(err)
			}
			select {
			case <-out.started:
			case <-time.After(2 * time.Second):
				t.Fatal("no downlink")
			}
			cancel()
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("downlink still blocked on stop")
			}
		})
	}
}
