//go:build !android

package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/xtls/xray-core/core"
	corestats "github.com/xtls/xray-core/features/stats"
)

func log(msg string) {
	fmt.Fprintln(os.Stderr, "VortexCore", time.Now().Format(time.DateTime), msg)
}

func protectFd(fd uintptr) bool { return true }
func sendOpenVpnEvent(slot uint32, code string) {
	if os.Getenv("VORTEX_TEST_VERIFIER") == "1" {
		fmt.Printf("ovpn_event %d %s\n", slot, code)
	}
}

func TestVortexCoreVersionAndLogPrefix(t *testing.T) {
	ver := vortexcoreVersion()
	if !strings.HasPrefix(ver, "VortexCore (") || !strings.Contains(ver, "Xray") {
		t.Fatalf("expected VortexCore Xray version statement, got: %s", ver)
	}
}

func TestVortexCoreDnsResolverList(t *testing.T) {
	t.Setenv("VORTEX_DNS_SERVERS", "1.1.1.1, tcp://9.9.9.9:5353, 2001:db8::1, udp://1.1.1.1, tcp://[2001:db8::2]:5353")
	want := []bootstrapDNSServer{
		{network: "udp", address: "1.1.1.1:53"},
		{network: "tcp", address: "9.9.9.9:5353"},
		{network: "udp", address: "[2001:db8::1]:53"},
		{network: "tcp", address: "[2001:db8::2]:5353"},
	}
	if servers := resolveDnsServers(); !slices.Equal(servers, want) {
		t.Fatalf("configured DNS transports, order or addresses changed: got %v want %v", servers, want)
	}
}

func TestVortexCoreDnsRetriesAfterSilentlyDroppedPackets(t *testing.T) {
	silent, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	ready := make(chan struct{})
	server := &dns.Server{
		Listener:          tcp,
		NotifyStartedFunc: func() { close(ready) },
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
			response := new(dns.Msg).SetReply(q)
			response.RecursionAvailable = true
			response.Answer = []dns.RR{&dns.A{
				Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.IPv4(192, 0, 2, 42),
			}}
			if err := w.WriteMsg(response); err != nil {
				t.Error(err)
			}
		}),
	}
	go func() {
		if err := server.ActivateAndServe(); err != nil {
			t.Error(err)
		}
	}()
	<-ready
	defer server.Shutdown()

	t.Setenv("VORTEX_DNS_SERVERS", silent.LocalAddr().String()+",tcp://"+tcp.Addr().String())
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	addresses, err := newBootstrapResolver(resolveDnsServers()).LookupIP(ctx, "ip4", "vortex-bootstrap.test.")
	if err != nil || len(addresses) != 1 || !addresses[0].Equal(net.IPv4(192, 0, 2, 42)) {
		t.Fatalf("TCP fallback did not return the expected address: %v, %v", addresses, err)
	}
}

func TestVortexCoreLeavesDefaultTCPBuffersToKernel(t *testing.T) {
	t.Setenv("VORTEX_SOCKET_BUFFER_BYTES", "")
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, syscall.IPPROTO_TCP)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fd)
	buffers := func() [2]int {
		t.Helper()
		var sizes [2]int
		for i, option := range []int{syscall.SO_SNDBUF, syscall.SO_RCVBUF} {
			size, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, option)
			if err != nil {
				t.Fatal(err)
			}
			sizes[i] = size
		}
		return sizes
	}
	before := buffers()
	tuneVortexSocket(fd, "tcp4")
	if after := buffers(); after != before {
		t.Fatalf("default TCP tuning replaced kernel buffers: before=%v after=%v", before, after)
	}
	t.Setenv("VORTEX_SOCKET_BUFFER_BYTES", "65536")
	tuneVortexSocket(fd, "tcp4")
	if after := buffers(); after != [2]int{131072, 131072} {
		t.Fatalf("explicit socket buffer override was not applied: %v", after)
	}
}

func TestVortexCoreProtectRequestReusesUnixSocket(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "ipc.sock")
	addr := &net.UnixAddr{Name: socketPath, Net: "unix"}
	server, err := net.ListenUnix("unix", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	sender, err := net.DialUnix("unix", nil, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	receiver, err := server.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()
	if err := receiver.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}

	raw, err := sender.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var socket string
	var linkErr error
	if err := raw.Control(func(fd uintptr) {
		socket, linkErr = os.Readlink(fmt.Sprintf("/proc/self/fd/%d", fd))
	}); err != nil || linkErr != nil {
		t.Fatalf("read IPC descriptor identity: %v %v", err, linkErr)
	}
	countDescriptors := func() int {
		t.Helper()
		fds, err := os.ReadDir("/proc/self/fd")
		if err != nil {
			t.Fatal(err)
		}
		count := 0
		for _, fd := range fds {
			target, _ := os.Readlink(filepath.Join("/proc/self/fd", fd.Name()))
			if target == socket {
				count++
			}
		}
		return count
	}
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, syscall.IPPROTO_UDP)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fd)

	before := countDescriptors()
	for range 32 {
		if err := sendProtectRequest(sender, fd, 42); err != nil {
			t.Fatal(err)
		}
		payload := make([]byte, len("protect 42\n"))
		oob := make([]byte, syscall.CmsgSpace(4))
		n, oobn, _, _, err := receiver.ReadMsgUnix(payload, oob)
		if err != nil {
			t.Fatal(err)
		}
		messages, err := syscall.ParseSocketControlMessage(oob[:oobn])
		if err != nil || len(messages) != 1 {
			t.Fatalf("expected one ancillary message: %v, %v", messages, err)
		}
		rights, err := syscall.ParseUnixRights(&messages[0])
		if err != nil || len(rights) != 1 {
			t.Fatalf("expected one protected descriptor: %v, %v", rights, err)
		}
		syscall.Close(rights[0])
		if _, err := io.ReadFull(receiver, payload[n:]); err != nil || string(payload) != "protect 42\n" {
			t.Fatalf("invalid protection request: %q, %v", payload, err)
		}
	}
	if after := countDescriptors(); after != before {
		t.Fatalf("protect duplicated IPC descriptors: before=%d after=%d", before, after)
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

func TestVortexCoreStartsFromConfigurationPipe(t *testing.T) {
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	// Exceed the pipe buffer so startup must consume the stream while Android writes.
	body := strings.Repeat(" ", 256*1024) + `{"stats":{},"outbounds":[{"protocol":"freedom"}]}`
	written := make(chan error, 1)
	go func() {
		_, err := io.WriteString(writer, body)
		writer.Close()
		written <- err
	}()
	if err := vortexcoreStart(reader, -1); err != nil {
		t.Fatalf("starting core from pipe: %v", err)
	}
	defer vortexcoreStop()
	if err := <-written; err != nil {
		t.Fatalf("writing config to pipe: %v", err)
	}
}

func TestVortexCoreExpectedErrorOnInvalidConfig(t *testing.T) {
	err := vortexcoreStart(strings.NewReader("{invalid-json"), -1)
	if err == nil {
		t.Fatalf("expected error on invalid JSON config, got nil")
	}
}

func TestVortexCoreIpcProtocolSmoke(t *testing.T) {
	if err := vortexcoreStart(strings.NewReader(`{"stats":{},"outbounds":[{"protocol":"blackhole"}]}`), -1); err != nil {
		t.Fatal(err)
	}
	defer vortexcoreStop()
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
				up, down, vu, vd, _ := trafficStats()
				_, _ = fmt.Fprintf(conn, "stats_resp %d %d %d %d\n", up, down, vu, vd)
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

	// 2. stats -> stats_resp 0 0 0 0
	if _, err := serverConn.Write([]byte("stats\n")); err != nil {
		t.Fatalf("write stats: %v", err)
	}
	statsLine, err := reader.ReadString('\n')
	if err != nil || strings.TrimSpace(statsLine) != "stats_resp 0 0 0 0" {
		t.Fatalf("expected 'stats_resp 0 0 0 0', got %q (err=%v)", statsLine, err)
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

func TestProtectionAckBoundToCurrentRequest(t *testing.T) {
	var p protector
	var stale uint64
	if p.request(func(seq uint64) error { stale = seq; return nil }, time.Millisecond) {
		t.Fatal("missing ACK authorized a socket")
	}
	if p.request(func(seq uint64) error {
		p.reply(stale, true)
		p.reply(seq, false)
		p.reply(seq, true)
		return nil
	}, time.Second) {
		t.Fatal("late ACK or duplicate overrode rejection")
	}
	if !p.request(func(seq uint64) error {
		p.reply(stale, false)
		p.reply(seq, true)
		return nil
	}, time.Second) {
		t.Fatal("late failure consumed the new reply")
	}
	if p.request(func(seq uint64) error { return io.ErrClosedPipe }, time.Second) {
		t.Fatal("IPC error accepted")
	}
}

func TestStatsDoNotBlockProtectionDuringStartup(t *testing.T) {
	xrayMu.Lock()
	defer xrayMu.Unlock()
	done := make(chan bool, 1)
	go func() { _, _, _, _, available := trafficStats(); done <- available }()
	select {
	case ready := <-done:
		if ready {
			t.Fatal("published counters before startup")
		}
	case <-time.After(time.Second):
		t.Fatal("stats blocked the IPC reader")
	}
}
