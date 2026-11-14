//go:build !android

package main

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xtls/xray-core/core"
	corestats "github.com/xtls/xray-core/features/stats"
)

func log(msg string) {
	fmt.Fprintln(os.Stderr, "VortexCore", time.Now().Format(time.DateTime), msg)
}

func protectFd(fd uintptr) {
}

func TestVortexCoreVersionAndLogPrefix(t *testing.T) {
	ver := vortexcoreVersion()
	if !strings.HasPrefix(ver, "VortexCore (") || !strings.Contains(ver, "Xray") {
		t.Fatalf("expected VortexCore Xray version statement, got: %s", ver)
	}
}

func TestVortexCoreDnsResolverList(t *testing.T) {
	t.Setenv("VORTEX_DNS_SERVERS", "1.1.1.1, tcp://9.9.9.9:5353, 8.8.8.8")
	servers := resolveDnsServers()
	if len(servers) < 4 {
		t.Fatalf("expected at least 4 DNS servers, got %v", servers)
	}
	if servers[0] != "1.1.1.1:53" || servers[1] != "9.9.9.9:5353" || servers[2] != "8.8.8.8:53" {
		t.Fatalf("unexpected DNS server order: %v", servers)
	}
}

func TestVortexCoreAcceptsVlessVmessTrojanShadowsocksAndAllowInsecureConfigs(t *testing.T) {
	configs := []struct {
		name string
		json string
	}{
		{
			name: "vless-ws-tls-bughost-sni-allowInsecure",
			json: `{
				"log": {"loglevel": "warning"},
				"stats": {},
				"inbounds": [{
					"tag": "tun-in",
					"port": 10808,
					"protocol": "socks",
					"settings": {"udp": true}
				}, {
					"tag": "verifier-in",
					"port": 10809,
					"protocol": "socks",
					"settings": {"udp": true}
				}],
				"outbounds": [{
					"tag": "proxy",
					"protocol": "vless",
					"settings": {
						"vnext": [{
							"address": "127.0.0.1",
							"port": 443,
							"users": [{"id": "00000000-0000-0000-0000-000000000001", "encryption": "none"}]
						}]
					},
					"streamSettings": {
						"network": "ws",
						"security": "tls",
						"tlsSettings": {
							"serverName": "bug.example.com",
							"allowInsecure": true,
							"verifyPeerCertByName": "bug.example.com"
						},
						"wsSettings": {"path": "/ws", "heartbeatPeriod": 5}
					}
				}, {
					"tag": "direct",
					"protocol": "freedom"
				}]
			}`,
		},
		{
			name: "trojan-grpc-tls",
			json: `{
				"log": {"loglevel": "warning"},
				"stats": {},
				"outbounds": [{
					"tag": "proxy",
					"protocol": "trojan",
					"settings": {
						"servers": [{
							"address": "127.0.0.1",
							"port": 443,
							"password": "test-password-only"
						}]
					},
					"streamSettings": {
						"network": "grpc",
						"security": "tls",
						"tlsSettings": {
							"serverName": "example.com",
							"verifyPeerCertByName": "example.com"
						},
						"grpcSettings": {
							"serviceName": "gun",
							"idle_timeout": 60,
							"health_check_timeout": 10,
							"permit_without_stream": true
						}
					}
				}]
			}`,
		},
		{
			name: "vmess-and-shadowsocks-outbounds",
			json: `{
				"log": {"loglevel": "warning"},
				"stats": {},
				"outbounds": [{
					"tag": "vmess-out",
					"protocol": "vmess",
					"settings": {
						"vnext": [{
							"address": "127.0.0.1",
							"port": 8443,
							"users": [{"id": "00000000-0000-0000-0000-000000000002", "alterId": 0, "security": "auto"}]
						}]
					}
				}, {
					"tag": "ss-out",
					"protocol": "shadowsocks",
					"settings": {
						"servers": [{
							"address": "127.0.0.1",
							"port": 8388,
							"method": "chacha20-ietf-poly1305",
							"password": "dummy-ss-password"
						}]
					}
				}]
			}`,
		},
	}

	for _, tc := range configs {
		t.Run(tc.name, func(t *testing.T) {
			xrayCfg, err := core.LoadConfig("json", strings.NewReader(tc.json))
			if err != nil {
				t.Fatalf("LoadConfig failed for %s: %v", tc.name, err)
			}
			instance, err := core.New(xrayCfg)
			if err != nil {
				t.Fatalf("core.New failed for %s: %v", tc.name, err)
			}
			if err := instance.Start(); err != nil {
				t.Fatalf("instance.Start failed for %s: %v", tc.name, err)
			}
			xrayServer = instance
			if s, ok := instance.GetFeature(corestats.ManagerType()).(corestats.Manager); ok {
				xrayStats = s
			}
			up, down := vortexcoreStats()
			if up != 0 || down != 0 {
				t.Fatalf("expected initial stats 0/0, got %d/%d", up, down)
			}
			vortexcoreStop()
			if xrayServer != nil {
				t.Fatalf("expected xrayServer to be nil after vortexcoreStop()")
			}
		})
	}
}

func TestVortexCoreExpectedErrorOnInvalidConfig(t *testing.T) {
	err := vortexcoreStart("{invalid-json", -1)
	if err == nil {
		t.Fatalf("expected error on invalid JSON config, got nil")
	}
}

func TestVortexCoreIpcProtocolSmoke(t *testing.T) {
	tmpDir := t.TempDir()
	sockPath := filepath.Join(tmpDir, "ipcsock")

	addr := &net.UnixAddr{Name: sockPath, Net: "unix"}
	listener, err := net.ListenUnix("unix", addr)
	if err != nil {
		t.Fatalf("ListenUnix failed: %v", err)
	}
	defer listener.Close()

	clientDone := make(chan error, 1)
	go func() {
		conn, err := net.DialUnix("unix", nil, addr)
		if err != nil {
			clientDone <- err
			return
		}
		defer conn.Close()

		scanner := bufio.NewScanner(conn)
		for scanner.Scan() {
			line := scanner.Text()
			splits := strings.Split(line, " ")
			switch splits[0] {
			case "ping":
				_, _ = conn.Write([]byte("pong\n"))
			case "stats":
				up, down := vortexcoreStats()
				_, _ = fmt.Fprintf(conn, "stats_resp %d %d\n", up, down)
			case "stop":
				vortexcoreStop()
				clientDone <- nil
				return
			}
		}
		clientDone <- scanner.Err()
	}()

	serverConn, err := listener.AcceptUnix()
	if err != nil {
		t.Fatalf("AcceptUnix failed: %v", err)
	}
	defer serverConn.Close()
	_ = serverConn.SetDeadline(time.Now().Add(5 * time.Second))

	reader := bufio.NewReader(serverConn)

	// 1. ping -> pong
	if _, err := serverConn.Write([]byte("ping\n")); err != nil {
		t.Fatalf("write ping: %v", err)
	}
	pongLine, err := reader.ReadString('\n')
	if err != nil || strings.TrimSpace(pongLine) != "pong" {
		t.Fatalf("expected pong, got %q (err=%v)", pongLine, err)
	}

	// 2. stats -> stats_resp 0 0
	if _, err := serverConn.Write([]byte("stats\n")); err != nil {
		t.Fatalf("write stats: %v", err)
	}
	statsLine, err := reader.ReadString('\n')
	if err != nil || strings.TrimSpace(statsLine) != "stats_resp 0 0" {
		t.Fatalf("expected 'stats_resp 0 0', got %q (err=%v)", statsLine, err)
	}

	// 3. stop -> clean exit
	if _, err := serverConn.Write([]byte("stop\n")); err != nil {
		t.Fatalf("write stop: %v", err)
	}
	if err := <-clientDone; err != nil {
		t.Fatalf("IPC client error: %v", err)
	}
	_ = os.Remove(sockPath)
}
