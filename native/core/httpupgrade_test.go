//go:build !android

package main

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/xtls/xray-core/transport/internet/httpupgrade"
)

func TestUpgradePreservesCoalescedServerBytes(t *testing.T) {
	for _, size := range []int{0, 1, 16, 4096} {
		client, server := net.Pipe()
		conn := &httpupgrade.ConnRF{Conn: client, Req: &http.Request{Method: "GET"}, First: true}
		_ = client.SetDeadline(time.Now().Add(2 * time.Second))
		data := bytes.Repeat([]byte{0, 1, 127, 254}, 20000)
		go func() {
			defer server.Close()
			_, _ = server.Write([]byte("HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 101 Chan"))
			_, _ = server.Write(append([]byte("ging\r\nUpgrade: WebSocket\r\nConnection: keep-alive, Upgrade\r\n\r\n"), data...))
		}()
		buffer := make([]byte, len(data))
		count, err := conn.Read(buffer[:size])
		if err != nil {
			t.Fatal(err)
		}
		if _, err = io.ReadFull(conn, buffer[count:]); err != nil || !bytes.Equal(data, buffer) {
			t.Fatalf("first read %d: corrupt data (%v)", size, err)
		}
		conn.Close()
	}
}

func TestUpgradeRejectsWrongStatusOrMissingTokens(t *testing.T) {
	for _, response := range []string{"HTTP/1.1 404 Not Found\r\nUpgrade: websocket\r\nConnection: Upgrade",
		"HTTP/1.1 200 OK\r\nUpgrade: websocket\r\nConnection: Upgrade",
		"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket",
		"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: other",
		"HTTP/1.1 101 Switching Protocols\r\nConnection: x-upgrade\r\nUpgrade: websocket"} {
		client, server := net.Pipe()
		conn := &httpupgrade.ConnRF{Conn: client, Req: &http.Request{Method: "GET"}, First: true}
		go func() { defer server.Close(); _, _ = io.WriteString(server, response+"\r\n\r\n") }()
		if _, err := conn.Read(nil); err == nil {
			t.Error("accepted invalid HTTP Upgrade")
		}
		conn.Close()
	}
}
