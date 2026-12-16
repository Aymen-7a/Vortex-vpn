//go:build !android

package main

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/xtls/xray-core/core"
	corestats "github.com/xtls/xray-core/features/stats"
	"golang.org/x/crypto/ssh"
	"golang.org/x/net/proxy"
)

func loopback(t *testing.T) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

func portNumber(l net.Listener) int { return l.Addr().(*net.TCPAddr).Port }
func freePort(t *testing.T) int     { l := loopback(t); defer l.Close(); return portNumber(l) }

// Only invoked by the local Android interop suite, via a private stdin pipe.
// This server echoes a channel on the same connection. It has no forwarding code.
func TestSSHPeer(t *testing.T) {
	if os.Getenv("VORTEX_TEST_MODE") != "ssh" {
		t.Skip("test helper")
	}
	input := bufio.NewScanner(os.Stdin)
	if !input.Scan() {
		t.Fatal("missing test nonce")
	}
	token := append([]byte(nil), input.Bytes()...)
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostKey, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	config := &ssh.ServerConfig{PasswordCallback: func(meta ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
		if meta.User() != "fixture" || subtle.ConstantTimeCompare(token, p) != 1 {
			return nil, fmt.Errorf("denied")
		}
		return nil, nil
	}}
	config.AddHostKey(hostKey)
	listener := loopback(t)
	fmt.Println("READY", portNumber(listener), ssh.FingerprintSHA256(hostKey.PublicKey()))
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				session, channels, requests, err := ssh.NewServerConn(c, config)
				if err != nil {
					return
				}
				defer session.Close()
				go ssh.DiscardRequests(requests)
				for incoming := range channels {
					if incoming.ChannelType() != "direct-tcpip" {
						_ = incoming.Reject(ssh.UnknownChannelType, "unsupported")
						continue
					}
					channel, requests, err := incoming.Accept()
					if err != nil {
						return
					}
					go ssh.DiscardRequests(requests)
					go func() { defer channel.Close(); _, _ = io.Copy(channel, channel) }()
				}
			}(conn)
		}
	}()
	input.Scan()
}

type object = map[string]any

func startPeer(t *testing.T, data object) *core.Instance {
	t.Helper()
	data["log"] = object{"loglevel": "none"}
	raw, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := loadVortexConfig(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	instance, err := core.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err = instance.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = instance.Close() })
	return instance
}

func runTransport(t *testing.T, proto, network, mode string, external bool) {
	t.Helper()
	endpoint := loopback(t)
	go func() {
		for {
			c, err := endpoint.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	port := freePort(t)
	identifier := func() string {
		b := make([]byte, 16)
		if _, err := rand.Read(b); err != nil {
			t.Fatal(err)
		}
		return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
	}
	credential := identifier()
	user := object{"id": credential}
	inbound := object{"clients": []object{user}}
	if proto == "vless" {
		inbound["decryption"] = "none"
	}
	if proto == "trojan" {
		user = object{"password": credential}
		inbound["clients"] = []object{user}
	}
	stream := object{"network": network, "security": "none"}
	if network != "tcp" {
		settings := object{"path": "/inner", "host": "virtual.example"}
		if network == "xhttp" {
			settings["mode"] = mode
		}
		if network == "ws" {
			settings["heartbeatPeriod"] = 1
		}
		stream[network+"Settings"] = settings
	}
	startPeer(t, object{
		"inbounds": []object{{"listen": "127.0.0.1", "port": port, "protocol": proto, "settings": inbound, "streamSettings": stream}},
		"outbounds": []object{{"protocol": "freedom", "settings": object{
			"redirect":   endpoint.Addr().String(),
			"finalRules": []object{{"action": "allow", "ip": []string{"127.0.0.1/32"}, "port": portNumber(endpoint)}, {"action": "block"}},
		}}},
	})
	if external {
		fmt.Println("READY", port)
		line, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if err != nil {
			t.Fatal("missing relay")
		}
		port, err = strconv.Atoi(strings.TrimSpace(line))
		if err != nil || port <= 0 || port > 65535 {
			t.Fatal("invalid relay port")
		}
	}
	account := &proxy.Auth{User: "v", Password: identifier()}
	for _, valid := range []bool{true, false} {
		if !valid {
			credential = identifier()
		}
		user = object{"id": credential}
		if proto == "vless" {
			user["encryption"] = "none"
		}
		settings := object{"vnext": []object{{"address": "127.0.0.1", "port": port, "users": []object{user}}}}
		if proto == "trojan" {
			settings = object{"servers": []object{{"address": "127.0.0.1", "port": port, "password": credential}}}
		}
		socks := freePort(t)
		server := startPeer(t, object{
			"stats":  object{},
			"policy": object{"system": object{"statsInboundUplink": true, "statsInboundDownlink": true}},
			"inbounds": []object{{"listen": "127.0.0.1", "tag": "verifier-in", "port": socks, "protocol": "socks",
				"settings": object{"auth": "password", "accounts": []object{{"user": account.User, "pass": account.Password}}}}},
			"outbounds": []object{{"protocol": proto, "tag": "selected", "settings": settings, "streamSettings": stream}},
			"routing":   object{"rules": []object{{"type": "field", "inboundTag": []string{"verifier-in"}, "outboundTag": "selected"}}},
		})
		dialer, err := proxy.SOCKS5("tcp", fmt.Sprintf("127.0.0.1:%d", socks), account, &net.Dialer{Timeout: 4 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		flow, err := dialer.Dial("tcp", endpoint.Addr().String())
		if err != nil {
			if valid {
				t.Fatal(err)
			}
			continue
		}
		defer flow.Close()
		duration := 6 * time.Second
		if !valid {
			duration = 2300 * time.Millisecond
		}
		_ = flow.SetDeadline(time.Now().Add(duration))
		payload := make([]byte, 2048)
		if _, err = rand.Read(payload); err != nil {
			t.Fatal(err)
		}
		if _, err = flow.Write(payload); err != nil && valid {
			t.Fatal(err)
		}
		reply := make([]byte, len(payload))
		_, err = io.ReadFull(flow, reply)
		if valid {
			if err != nil || !bytes.Equal(payload, reply) {
				t.Fatalf("authenticated echo missing: %v", err)
			}
			if network == "ws" {
				time.Sleep(1200 * time.Millisecond)
				if _, err = flow.Write(payload); err != nil {
					t.Fatal(err)
				}
				if _, err = io.ReadFull(flow, reply); err != nil || !bytes.Equal(payload, reply) {
					t.Fatal("idle WS echo failed")
				}
			}
			assertProbeStats(t, server)
		} else if err == nil && bytes.Equal(payload, reply) {
			t.Fatal("wrong inner credentials passed data")
		}
		flow.Close()
	}
	if external {
		fmt.Println("CHECKED")
	}
}

func TestXrayTransportMatrix(t *testing.T) {
	if mode := os.Getenv("VORTEX_TEST_MODE"); strings.HasPrefix(mode, "xray:") {
		parts := strings.Split(mode, ":")
		runTransport(t, parts[1], parts[2], parts[3], true)
		return
	}
	for _, proto := range []string{"vless", "vmess", "trojan"} {
		for _, network := range []string{"tcp", "ws", "httpupgrade", "xhttp"} {
			t.Run(proto+"/"+network, func(t *testing.T) { runTransport(t, proto, network, "packet-up", false) })
		}
	}
}

func assertProbeStats(t *testing.T, s *core.Instance) {
	t.Helper()
	xrayMu.Lock()
	original, manager := xrayServer, xrayStats
	xrayServer = s
	xrayStats = s.GetFeature(corestats.ManagerType()).(corestats.Manager)
	xrayMu.Unlock()
	defer func() {
		xrayMu.Lock()
		defer xrayMu.Unlock()
		xrayServer, xrayStats = original, manager
	}()
	up, down := inboundStats("verifier-in")
	if up <= 0 || down <= 0 {
		t.Fatalf("missing bidirectional verifier counters (%d, %d)", up, down)
	}
	if u, d := vortexcoreStats(); u != 0 || d != 0 {
		t.Fatal("probe counted as real traffic")
	}
}
