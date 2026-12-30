//go:build interop && soak && linux && !android

package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/uuid"
	"github.com/xtls/xray-core/core"
	ob "github.com/xtls/xray-core/features/outbound"
)

// One authenticated stream per case. No application request, socket replacement
// or Java preface relay is allowed between the two exchanges.
func TestStandardIdleTransports(t *testing.T) {
	// Optional extended local runs may only lengthen the CI matrix.
	var extended time.Duration
	switch os.Getenv("VORTEX_LONG_IDLE_HOURS") {
	case "":
	case "5":
		extended = 5 * time.Hour
	case "10":
		extended = 10 * time.Hour
	default:
		t.Fatal("expected 5 or 10 hours")
	}
	for _, protocol := range []string{"vless", "vmess", "trojan"} {
		for _, network := range []string{"tcp", "ws", "httpupgrade", "xhttp", "grpc"} {
			for _, security := range []string{"none", "tls"} {
				t.Run(protocol+"-"+network+"-"+security, func(t *testing.T) {
					client := startIdlePeers(t, protocol, network, security, extended)
					t.Parallel()
					idle := 335 * time.Second
					if network == "grpc" {
						// Exercise three client keepalives under grpc-go's default enforcement policy.
						idle = 16 * time.Minute
					}
					idle = max(idle, extended)
					ctx, cancel := context.WithTimeout(t.Context(), idle+25*time.Second)
					defer cancel()
					dest := xnet.TCPDestination(xnet.DomainAddress("echo.test"), 7341)
					conn, err := core.Dial(ctx, client, dest)
					if err != nil {
						t.Fatal(err)
					}
					defer conn.Close()
					exchange := func(phase string) {
						t.Helper()
						message := []byte(t.Name() + phase)
						done := make(chan error, 1)
						go func() {
							if _, err := conn.Write(message); err != nil {
								done <- err
								return
							}
							reply := make([]byte, len(message))
							_, err := io.ReadFull(conn, reply)
							if err == nil && !bytes.Equal(message, reply) {
								err = fmt.Errorf("data mismatch")
							}
							done <- err
						}()
						select {
						case err := <-done:
							if err != nil {
								t.Fatalf("%s: %v", phase, err)
							}
						case <-time.After(10 * time.Second):
							t.Fatalf("%s timed out", phase)
						}
					}
					exchange("before")
					timer := time.NewTimer(idle)
					defer timer.Stop()
					select {
					case <-ctx.Done():
						t.Fatal("idle interrupted")
					case <-timer.C:
					}
					exchange("after")
				})
			}
		}
	}
}

func startIdlePeers(t *testing.T, protocol, network, security string, extended time.Duration) *core.Instance {
	t.Helper()
	stream := object{"network": network, "security": security,
		"sockopt": object{"tcpKeepAliveIdle": 8, "tcpKeepAliveInterval": 4, "tcpUserTimeout": 20000}}
	alpn := []string{"http/1.1"}
	switch network {
	case "grpc":
		stream["grpcSettings"] = object{"serviceName": "Tunnel", "idle_timeout": 310,
			"health_check_timeout": 10, "permit_without_stream": false}
		alpn = []string{"h2"}
	case "ws":
		stream["wsSettings"] = object{"path": "/inner", "host": "inner.test", "heartbeatPeriod": 5}
	case "httpupgrade":
		stream["httpupgradeSettings"] = object{"path": "/inner", "host": "inner.test"}
	case "xhttp":
		stream["xHttpSettings"] = object{"path": "/inner", "host": "inner.test"}
	}
	if security == "tls" {
		stream["tlsSettings"] = object{"serverName": "inner.test", "alpn": alpn}
	}
	incoming, err := serverTransport(stream)
	if err != nil {
		t.Fatal(err)
	}
	address := listen()
	endpoint := address.Addr().(*net.TCPAddr)
	address.Close()
	token := uuid.New()
	user := object{"id": token.String()}
	serverSettings := object{"clients": []object{user}}
	clientSettings := object{"address": "127.0.0.1", "port": endpoint.Port, "level": 7}
	switch protocol {
	case "vless":
		serverSettings["decryption"] = "none"
		clientSettings["id"], clientSettings["encryption"] = user["id"], "none"
	case "vmess":
		clientSettings["id"], clientSettings["security"] = user["id"], "auto"
	case "trojan":
		user["password"], clientSettings["password"] = token.String(), token.String()
	}
	server, err := start(object{
		"policy": object{"levels": object{"0": object{"connIdle": max(3600, int(extended.Seconds())+120)}}},
		"inbounds": []object{{"listen": "127.0.0.1", "port": endpoint.Port, "protocol": protocol,
			"settings": serverSettings, "streamSettings": incoming}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	if err := server.GetFeature(ob.ManagerType()).(ob.Manager).AddHandler(context.Background(), echoHandler{}); err != nil {
		t.Fatal(err)
	}
	if network == "grpc" {
		deadline := time.Now().Add(3 * time.Second)
		for {
			c, err := net.DialTimeout("tcp4", endpoint.String(), 100*time.Millisecond)
			if err == nil {
				c.Close()
				break
			}
			if time.Now().After(deadline) {
				t.Fatal(err)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	level := object{"connIdle": 86400, "uplinkOnly": 120, "downlinkOnly": 120}
	client, err := start(object{
		"policy": object{"levels": object{"0": level, "7": level}},
		"outbounds": []object{{"protocol": protocol, "settings": clientSettings, "streamSettings": stream}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	return client
}
