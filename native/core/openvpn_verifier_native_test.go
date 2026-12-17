//go:build openvpn && cgo && !android

package main

import (
	"bufio"
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport"

	"vortexcore/openvpn"
)

// This uses the real C++ bridge's parser and Go outbound, not an injected
// failure callback; no valid profile, network access or credentials are needed.
func TestOpenVPNNativeParserFailureToVerifierIPC(t *testing.T) {
	for _, inbound := range []string{"verifier-in", "tun-in"} {
		t.Run(inbound, func(t *testing.T) {
			server, app := net.Pipe()
			defer server.Close()
			defer app.Close()
			if err := app.SetReadDeadline(time.Now().Add(8 * time.Second)); err != nil {
				t.Fatal(err)
			}
			old := reportOpenVPNVerifierFailure
			reportOpenVPNVerifierFailure = openVPNVerifierIPCReporter(server, &sync.Mutex{})
			defer func() { reportOpenVPNVerifierFailure = old }()

			var sockets atomic.Int32
			client, err := openvpn.New(openvpn.Config{
				Host: "127.0.0.1", Port: 1194, Proto: "tcp", Profile: "client\nremote",
			}, func(uintptr) bool { sockets.Add(1); return false })
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			outbound := openVPNOutbound{Client: client}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			ctx = session.ContextWithInbound(ctx, &session.Inbound{Tag: inbound})
			ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{
				Target: xnet.TCPDestination(xnet.IPAddress([]byte{127, 0, 0, 1}), 8042),
			}})
			result := make(chan error, 1)
			go func() {
				result <- outbound.Process(ctx, &transport.Link{}, nil)
				server.Close()
			}()
			scanner := bufio.NewScanner(app)
			var lines []string
			for scanner.Scan() {
				lines = append(lines, scanner.Text())
			}
			if err := scanner.Err(); err != nil {
				t.Fatal(err)
			}
			select {
			case err = <-result:
				if !errors.Is(err, openvpn.FailureInvalidProfile) || ctx.Err() != nil {
					t.Fatalf("native outcome %T %v, want invalid profile", err, err)
				}
			case <-ctx.Done():
				t.Fatal("native outcome was not returned")
			}
			want := ""
			if inbound == "verifier-in" {
				want = "openvpn_profile_invalid"
			}
			if got := strings.Join(lines, ","); got != want || sockets.Load() != 0 {
				t.Fatalf("wire=%q, want %q; protected sockets=%d", got, want, sockets.Load())
			}
		})
	}
}
