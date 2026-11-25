//go:build !android

package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/apernet/quic-go/http3"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/hysteria"
	xtls "github.com/xtls/xray-core/transport/internet/tls"
)

func TestHysteriaAuthenticatesServerBeforeSendingCredentials(t *testing.T) {
	template := httptest.NewTLSServer(nil)
	cert := template.TLS.Certificates[0]
	template.Close()
	pin := sha256.Sum256(cert.Certificate[0])

	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	authenticated := make(chan bool, 1)
	server := &http3.Server{
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h3"}},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			authenticated <- r.Header.Get(hysteria.RequestHeaderAuth) == "test-auth"
			w.WriteHeader(http.StatusForbidden)
		}),
	}
	go server.Serve(socket)
	defer server.Close()
	dest := xnet.UDPDestination(xnet.LocalHostIP, xnet.Port(socket.LocalAddr().(*net.UDPAddr).Port))

	for _, tc := range []struct {
		name        string
		fingerprint string
		pins        [][]byte
		wantAuth    bool
	}{
		{name: "untrusted"},
		{name: "wrong-pin", pins: [][]byte{make([]byte, 32)}},
		{name: "trusted-pin", pins: [][]byte{pin[:]}, wantAuth: true},
		{name: "explicit-insecure", fingerprint: "unsafe", wantAuth: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			stream := &internet.MemoryStreamConfig{
				ProtocolSettings: &hysteria.Config{Auth: "test-auth"},
				SecuritySettings: &xtls.Config{
					ServerName: "example.com", NextProtocol: []string{"h3"},
					VerifyPeerCertByName: []string{"example.com"}, PinnedPeerCertSha256: tc.pins, Fingerprint: tc.fingerprint,
				},
			}
			_, err := hysteria.Dial(ctx, dest, stream)
			if err == nil {
				t.Fatal("expected certificate rejection or HTTP 403")
			}
			select {
			case ok := <-authenticated:
				if !tc.wantAuth || !ok || !strings.Contains(err.Error(), "403") {
					t.Fatal("unexpected credentials on the HTTP/3 request")
				}
			default:
				if tc.wantAuth || ctx.Err() != nil {
					t.Fatalf("unexpected QUIC failure: %v", err)
				}
			}
		})
	}
}
