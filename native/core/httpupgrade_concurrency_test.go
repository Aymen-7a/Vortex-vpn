//go:build !android

package main

import (
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/transport/internet/httpupgrade"
)

// A reader entering before the handshake completes must never see the header
// or read bytes directly from underneath the handshake's buffered reader.
func TestUpgradeSerializesInitialReads(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	gated := &upgradeReadGate{Conn: client, first: make(chan struct{}), next: make(chan struct{}), release: make(chan struct{})}
	conn := &httpupgrade.ConnRF{Conn: gated, Req: &http.Request{Method: "GET"}, First: true}
	defer conn.Close()
	_ = client.SetDeadline(time.Now().Add(4 * time.Second))

	type result struct {
		data byte
		err  error
	}
	reads := make(chan result, 2)
	read := func() {
		var one [1]byte
		_, err := io.ReadFull(conn, one[:])
		reads <- result{one[0], err}
	}
	go read()
	select {
	case <-gated.first:
	case <-time.After(2 * time.Second):
		close(gated.release)
		t.Fatal("first read did not begin")
	}
	second := make(chan struct{})
	go func() { close(second); read() }()
	<-second
	select {
	case <-gated.next:
		close(gated.release)
		t.Fatal("second reader reached the underlying socket during HTTP Upgrade")
	case <-time.After(100 * time.Millisecond):
		close(gated.release)
	}
	go func() {
		_, _ = io.WriteString(server, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\nAB")
	}()

	seen := make(map[byte]bool)
	for i := 0; i < 2; i++ {
		select {
		case result := <-reads:
			if result.err != nil {
				t.Fatal(result.err)
			}
			seen[result.data] = true
		case <-time.After(5 * time.Second):
			t.Fatal("payload read did not finish")
		}
	}
	if !seen['A'] || !seen['B'] {
		t.Fatal("readers did not receive exactly the two payload bytes")
	}
}

type upgradeReadGate struct {
	net.Conn
	calls                atomic.Int32
	first, next, release chan struct{}
}

func (g *upgradeReadGate) Read(p []byte) (int, error) {
	switch g.calls.Add(1) {
	case 1:
		close(g.first)
		<-g.release
	case 2:
		close(g.next)
	}
	return g.Conn.Read(p)
}
