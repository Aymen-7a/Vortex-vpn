//go:build interop && linux && !android

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/transport/internet"
	"golang.org/x/net/proxy"
	"golang.org/x/net/websocket"
	"vortexcore/openvpn"
)

// This executable doubles as the isolated server's userspace TUN. It never
// changes host routes and never needs CAP_NET_ADMIN.
func TestMain(m *testing.M) {
	if os.Getenv("TUNTAP_SOCKET_FD") != "" {
		if openvpn.ServeTestInterface() != nil {
			os.Exit(1)
		}
		return
	}
	if mode := os.Getenv("VORTEX_TEST_SSH"); mode != "" {
		if serveSSH(mode) != nil {
			os.Exit(1)
		}
		return
	}
	os.Exit(m.Run())
}

type testVPN struct {
	cfg  openvpn.Config
	ca   []byte
	pair tls.Certificate
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func ephemeralCertificates(t *testing.T) (ca, crt, key []byte) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(t, err)
	now := time.Now()
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Temporary VPN test CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(3 * time.Hour), BasicConstraintsValid: true,
		IsCA: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	der, err := x509.CreateCertificate(rand.Reader, root, root, &caKey.PublicKey, caKey)
	check(t, err)
	ca = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	serverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(t, err)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "server.test"},
		DNSNames: []string{"server.test"}, NotBefore: root.NotBefore, NotAfter: root.NotAfter, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	if strings.Contains(os.Getenv("VORTEX_JAVA_LAYERS"), "https") {
		leaf.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1)}
	}
	der, err = x509.CreateCertificate(rand.Reader, leaf, root, &serverKey.PublicKey, caKey)
	check(t, err)
	crt = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	der, err = x509.MarshalPKCS8PrivateKey(serverKey)
	check(t, err)
	key = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	return
}

func serveVPN(t *testing.T, protocol string) testVPN {
	t.Helper()
	binary := os.Getenv("VORTEX_OPENVPN_SERVER")
	if binary == "" {
		t.Fatal("Set VORTEX_OPENVPN_SERVER to OpenVPN 2.7 or later")
	}
	self, err := os.Executable()
	check(t, err)
	dir := t.TempDir()
	write := func(name string, data []byte, mode os.FileMode) {
		check(t, os.WriteFile(filepath.Join(dir, name), data, mode))
	}
	ca, crt, key := ephemeralCertificates(t)
	pair, err := tls.X509KeyPair(crt, key)
	check(t, err)
	write("ca.pem", ca, 0600)
	write("server.crt", crt, 0600)
	write("server.key", key, 0600)
	random := make([]byte, 24)
	_, err = rand.Read(random)
	check(t, err)
	pass := hex.EncodeToString(random)
	write("expected", []byte("loopback\n"+pass+"\n"), 0600)
	write("verify", []byte("#!/bin/sh\nexec /usr/bin/cmp -s expected \"$1\"\n"), 0700)
	var port int
	proto, clientProto := "tcp-server", "tcp-client"
	if protocol == "udp" {
		conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
		check(t, err)
		port = conn.LocalAddr().(*net.UDPAddr).Port
		conn.Close()
		proto, clientProto = "udp", "udp"
	} else {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		check(t, err)
		port = l.Addr().(*net.TCPAddr).Port
		l.Close()
	}
	cmd := exec.Command(binary, "--local", "127.0.0.1", "--port", strconv.Itoa(port), "--proto", proto,
		"--dev", "tun", "--dev-node", "unix:"+self, "--topology", "subnet", "--server", "10.77.0.0", "255.255.255.0",
		"--script-security", "2", "--ca", "ca.pem", "--cert", "server.crt", "--key", "server.key", "--dh", "none",
		"--verify-client-cert", "none", "--auth-user-pass-verify", "./verify", "via-file", "--tmp-dir", dir,
		"--keepalive", "5", "25", "--push", "dhcp-option DNS 10.77.0.1", "--verb", "3")
	if os.Getenv("VORTEX_TEST_VERIFIER") == "1" {
		cmd.Args = append(cmd.Args, "--setenv", "VORTEX_INTEROP_HTTPS", "1")
	}
	cmd.Dir = dir
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	output, err := cmd.StdoutPipe()
	check(t, err)
	cmd.Stderr = cmd.Stdout
	check(t, cmd.Start())
	ready := make(chan bool, 1)
	go func() {
		scanner := bufio.NewScanner(output)
		for scanner.Scan() {
			if strings.Contains(scanner.Text(), "Initialization Sequence Completed") {
				ready <- true
			}
		}
		close(ready)
	}()
	t.Cleanup(func() {
		_ = cmd.Process.Signal(os.Interrupt)
		done := make(chan struct{})
		go func() { _ = cmd.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			cmd.Process.Kill()
			<-done
		}
	})
	select {
	case ok := <-ready:
		if !ok {
			t.Fatal("test server startup failed")
		}
	case <-time.After(6 * time.Second):
		t.Fatal("test server did not start")
	}
	config := fmt.Sprintf("client\ndev tun\nproto %s\nremote 127.0.0.1 %d\nremote-cert-tls server\nverify-x509-name server.test name\nauth-user-pass\n<ca>\n%s</ca>\n", clientProto, port, ca)
	return testVPN{openvpn.Config{Profile: config, Host: "127.0.0.1", Port: port, Proto: protocol, Username: "loopback", Password: pass}, ca, pair}
}

func exchangeVPN(c net.Conn, size int) error {
	defer c.Close()
	payload := make([]byte, size)
	if _, err := rand.Read(payload); err != nil {
		return err
	}
	if n, err := c.Write(payload); err != nil || n != len(payload) {
		return errors.New("tunnel write failed")
	}
	reply := make([]byte, len(payload))
	if _, err := io.ReadFull(c, reply); err != nil {
		return errors.New("tunnel read failed")
	}
	if !bytes.Equal(payload, reply) {
		return errors.New("tunnel data corrupted")
	}
	return nil
}

func TestOpenVPNDataChannel(t *testing.T) {
	for _, protocol := range []string{"tcp", "udp"} {
		t.Run(protocol, func(t *testing.T) {
			s := serveVPN(t, protocol)
			var protected, connected atomic.Bool
			c, err := openvpn.New(s.cfg, func(fd int) bool { protected.Store(fd >= 0); return fd >= 0 }, func(code string) {
				t.Log(code)
				if code == "CONNECTED" {
					connected.Store(true)
				}
			})
			check(t, err)
			defer c.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
			defer cancel()
			for _, network := range []string{"tcp", "udp"} {
				conn, err := c.DialContext(ctx, network, "echo.test:7341")
				check(t, err)
				conn.SetDeadline(time.Now().Add(4 * time.Second))
				size := 32771
				if network == "udp" {
					size = 1237
				}
				check(t, exchangeVPN(conn, size))
			}
			if !protected.Load() || !connected.Load() {
				t.Fatal("missing protection or authentication")
			}
			if c, err := c.DialContext(ctx, "tcp", "absent.test:7341"); err == nil {
				c.Close()
				t.Fatal("accepted negative DNS response")
			}
		})
	}
}

func TestOpenVPNFailureCategories(t *testing.T) {
	s := serveVPN(t, "tcp")
	for _, reason := range []string{"PROTECT_FAILED", "AUTH_FAILED", "TLS_FAILED"} {
		t.Run(reason, func(t *testing.T) {
			cfg := s.cfg
			if reason == "AUTH_FAILED" {
				cfg.Password += "x"
			}
			if reason == "TLS_FAILED" {
				cfg.Profile = strings.ReplaceAll(cfg.Profile, "server.test", "different.test")
			}
			c, err := openvpn.New(cfg, func(int) bool { return reason != "PROTECT_FAILED" }, func(code string) { t.Log(code) })
			check(t, err)
			defer c.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
			defer cancel()
			if conn, err := c.DialContext(ctx, "tcp", "10.77.0.1:7341"); err == nil {
				conn.Close()
				t.Fatal("unexpected data channel")
			} else if err.Error() != "OpenVPN: "+reason {
				t.Fatalf("expected %s, got %v", reason, err)
			}
		})
	}
}

func checkXrayVPN(t *testing.T, cfg openvpn.Config) {
	t.Helper()
	config, err := json.Marshal(map[string]any{
		"log": map[string]string{"loglevel": "none"}, "stats": map[string]any{},
		"outbounds": []any{map[string]any{"tag": "selected", "protocol": "openvpn", "settings": cfg}},
	})
	check(t, err)
	check(t, vortexcoreStart(bytes.NewReader(config), -1))
	defer vortexcoreStop()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	for _, n := range []xnet.Network{xnet.Network_TCP, xnet.Network_UDP} {
		dest := xnet.Destination{Network: n, Address: xnet.DomainAddress("echo.test"), Port: 7341}
		conn, err := core.Dial(ctx, xrayServer, dest)
		check(t, err)
		size := 32771
		if n == xnet.Network_UDP {
			size = 1237
		}
		done := make(chan error, 1)
		go func() { done <- exchangeVPN(conn, size) }()
		select {
		case err := <-done:
			check(t, err)
		case <-ctx.Done():
			conn.Close()
			t.Fatal("Xray peer timeout")
		}
	}
}

func TestOpenVPNXrayOutbound(t *testing.T) {
	s := serveVPN(t, "tcp")
	if mode := os.Getenv("VORTEX_JAVA_LAYERS"); mode != "" {
		viaJava(t, s, mode)
		return
	}
	checkXrayVPN(t, s.cfg)
}

// A raw upgrade can be followed by another HTTP response from the relay.
// In the delayed cases the peer must see the actual first OpenVPN packet,
// not another HTTP request. Replay that packet unchanged to the real server.
func readClientReset(c net.Conn) ([]byte, error) {
	var prefix [2]byte
	if _, err := io.ReadFull(c, prefix[:]); err != nil {
		return nil, err
	}
	size := int(binary.BigEndian.Uint16(prefix[:]))
	if size == 0 || size > 4096 {
		return nil, errors.New("expected a bounded OpenVPN control packet")
	}
	packet := make([]byte, size+2)
	copy(packet, prefix[:])
	if _, err := io.ReadFull(c, packet[2:]); err != nil {
		return nil, err
	}
	if packet[2]>>3 != 7 { // P_CONTROL_HARD_RESET_CLIENT_V2 on this profile
		return nil, errors.New("expected an OpenVPN client reset")
	}
	return packet, nil
}

// The Java test starts this binary once per combination. The only possible
// backend is the just-created temporary VPN server on loopback.
func viaJava(t *testing.T, s testVPN, mode string) {
	serverPort := s.cfg.Port
	frontPort := serverPort
	denied := strings.Contains(mode, "-deny")
	incomplete := denied || strings.HasSuffix(mode, "-silent") || strings.HasSuffix(mode, "-wrong")
	var accepted atomic.Bool
	if mode != "direct" {
		front, err := net.Listen("tcp4", "127.0.0.1:0")
		check(t, err)
		defer front.Close()
		frontPort = front.Addr().(*net.TCPAddr).Port
		forward := func(c net.Conn, initial []byte) {
			backend, err := net.DialTimeout("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(serverPort)), time.Second)
			if err != nil {
				return
			}
			defer backend.Close()
			accepted.Store(true)
			go io.Copy(backend, io.MultiReader(bytes.NewReader(initial), c))
			_, _ = io.Copy(c, backend)
		}
		go func() {
			outer := &tls.Config{Certificates: []tls.Certificate{s.pair}, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}}
			if strings.Contains(mode, "rfc6455") {
				srv := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: websocket.Server{
					Handler: func(ws *websocket.Conn) {
						if strings.Contains(mode, "tls") {
							negotiated := ws.Request().TLS
							if negotiated == nil || negotiated.ServerName != "server.test" || negotiated.NegotiatedProtocol != "http/1.1" {
								return
							}
						}
						ws.PayloadType = websocket.BinaryFrame
						ws.SetDeadline(time.Now().Add(20 * time.Second))
						forward(ws, nil)
					},
				}}
				listener := front
				if strings.Contains(mode, "tls") {
					listener = tls.NewListener(front, outer)
				}
				_ = srv.Serve(listener)
				return
			}
			c, err := front.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(20 * time.Second))
			if strings.Contains(mode, "https") {
				proxy := tls.Server(c, outer)
				if proxy.Handshake() != nil {
					return
				}
				c = proxy
			}
			if strings.Contains(mode, "connect") {
				var req []byte
				b := make([]byte, 1)
				for !bytes.HasSuffix(req, []byte("\r\n\r\n")) {
					if _, err := io.ReadFull(c, b); err != nil || len(req) > 4096 {
						return
					}
					req = append(req, b[0])
				}
				port := serverPort
				if strings.Contains(mode, "same") {
					port = frontPort
				}
				if !bytes.HasPrefix(req, []byte(fmt.Sprintf("CONNECT 127.0.0.1:%d HTTP/1.1\r\n", port))) {
					return
				}
				if strings.HasPrefix(mode, "file-") && !bytes.Contains(req, []byte("\r\nUser-Agent: Relay Check\r\n")) {
					return
				}
				if _, err := io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
					return
				}
			}
			if strings.Contains(mode, "payload") {
				header := "GET /prelude HTTP/1.1\r\nHost: outer.test\r\n\r\n"
				got := make([]byte, len(header))
				if _, err := io.ReadFull(c, got); err != nil || string(got) != header {
					return
				}
				if _, err := io.WriteString(c, "HTTP/1.1 101 <b>Payload</b>\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"); err != nil {
					return
				}
			}
			if strings.Contains(mode, "tls") {
				wrapped := tls.Server(c, outer)
				if wrapped.Handshake() != nil || wrapped.ConnectionState().ServerName != "server.test" {
					return
				}
				if strings.Contains(mode, "upgrade") && wrapped.ConnectionState().NegotiatedProtocol != "http/1.1" {
					return
				}
				c = wrapped
			}
			if strings.Contains(mode, "staged") {
				status := "GET /status HTTP/1.1\r\nHost: outer.test\r\n\r\n"
				got := make([]byte, len(status))
				if _, err := io.ReadFull(c, got); err != nil || string(got) != status {
					return
				}
				if _, err := io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK"); err != nil {
					return
				}
			}
			var initial []byte
			if strings.Contains(mode, "upgrade") {
				path := "/openvpn-test-stream"
				if strings.Contains(mode, "tls") || (!strings.HasPrefix(mode, "file-") && strings.Contains(mode, "-extra")) || denied {
					path = "/tunnel"
				}
				if strings.Contains(mode, "-notfound") {
					// The initial document and the Upgrade use the same path.
					first := "GET " + path + " HTTP/1.1\r\nHost: outer.test\r\n\r\n"
					got := make([]byte, len(first))
					if _, err := io.ReadFull(c, got); err != nil || string(got) != first {
						return
					}
					page := "<html>\r\n<head><title>404 Not Found</title></head>\r\n<body><center><h1>404 Not Found</h1></center><hr><center>test</center></body>\r\n</html>\r\n"
					if _, err := fmt.Fprintf(c, "HTTP/1.1 404 Not Found\r\nContent-Type: text/html; charset=utf-8\r\n"+
						"Transfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n%x\r\n%s\r\n0\r\n\r\n", len(page), page); err != nil {
						return
					}
				}
				header := "GET " + path + " HTTP/1.1\r\nHost: outer.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
				got := make([]byte, len(header))
				if _, err := io.ReadFull(c, got); err != nil || string(got) != header {
					return
				}
				const upgrade = "HTTP/1.1 101 <b>Payload</b>\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
				response := upgrade
				if strings.Contains(mode, "-multiport") {
					response = "HTTP/1.1 101 Multi Port Proxy\r\nContent-Length: 0\r\n\r\nHTTP/1.1 200 Connection Established\r\n\r\n"
				}
				if strings.Contains(mode, "-extra101") {
					response += "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
				}
				if _, err := io.WriteString(c, response); err != nil {
					return
				}
			}
			if incomplete || strings.Contains(mode, "-extra200") {
				initial, err = readClientReset(c)
				if err != nil {
					return
				}
				var reply string
				switch {
				case strings.Contains(mode, "-extra200"):
					reply = "HTTP/1.1 200 Connection established\r\n\r\n"
				case strings.Contains(mode, "-deny400"):
					reply = "HTTP/1.1 400 Bad Request\r\n\r\n"
				case strings.Contains(mode, "-deny403"):
					reply = "HTTP/1.1 403 Forbidden\r\nContent-Length: 6\r\n\r\nDenied"
				case strings.Contains(mode, "-deny407"):
					reply = "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"private-test\"\r\n\r\n"
				case strings.Contains(mode, "-denyhtml"):
					reply = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 6\r\n\r\nDenied"
				case strings.HasSuffix(mode, "-wrong"):
					reply = "SSH-2.0-test-peer\r\n"
				}
				if strings.Contains(mode, "-extra200") || strings.Contains(mode, "-deny407") {
					if _, err := io.WriteString(c, reply[:2]); err != nil {
						return
					}
					reply = reply[2:]
				}
				if reply != "" {
					if _, err := io.WriteString(c, reply); err != nil {
						return
					}
				}
			}
			if incomplete {
				accepted.Store(true)
				_, _ = io.Copy(io.Discard, c)
				return
			}
			forward(c, initial)
		}()
	}
	check(t, json.NewEncoder(os.Stdout).Encode(map[string]any{"profile": s.cfg.Profile, "user": s.cfg.Username,
		"pass": s.cfg.Password, "ca": string(s.ca), "frontPort": frontPort, "serverPort": serverPort}))
	var cfg openvpn.Config
	if json.NewDecoder(os.Stdin).Decode(&cfg) != nil || cfg.Host != "127.0.0.1" || cfg.Proto != "tcp" || cfg.Wrapped != (mode != "direct") ||
		(!cfg.Wrapped && cfg.Port != serverPort) {
		t.Fatal("incorrect runtime profile")
	}
	if incomplete {
		var ready atomic.Bool
		client, err := openvpn.New(cfg, func(int) bool { return true }, func(code string) {
			if code == "CONNECTED" {
				ready.Store(true)
			}
		})
		check(t, err)
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		conn, err := client.DialContext(ctx, "tcp", "10.77.0.1:7341")
		if conn != nil {
			conn.Close()
		}
		client.Close()
		if err == nil || conn != nil || ready.Load() {
			t.Fatal("proxy reply was mistaken for a native OpenVPN session")
		}
	} else if os.Getenv("VORTEX_TEST_VERIFIER") == "1" {
		s.cfg = cfg
		verifySocksRoute(t, s)
	} else {
		checkXrayVPN(t, cfg)
	}
	if mode != "direct" && !accepted.Load() {
		t.Fatal("did not traverse Java relay")
	}
	fmt.Println("OK")
}

func TestOpenVPNRejectsIncompleteSessionAndStops(t *testing.T) {
	ca, _, _ := ephemeralCertificates(t)
	for _, tc := range []struct {
		name  string
		reply []byte
	}{
		{"silence", nil},
		{"reset", []byte{0, 26, 0x40, 1, 2, 3, 4, 5, 6, 7, 8, 1, 0, 0, 0, 0}},
		{"html", []byte("<html><body>Forbidden</body></html>")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			check(t, err)
			defer ln.Close()
			check(t, ln.SetDeadline(time.Now().Add(4*time.Second)))
			port := ln.Addr().(*net.TCPAddr).Port
			cfg := openvpn.Config{Profile: fmt.Sprintf("client\ndev tun\nproto tcp-client\nremote 127.0.0.1 %d\nremote-cert-tls server\nauth-user-pass\n<ca>\n%s</ca>\n", port, ca),
				Host: "127.0.0.1", Port: port, Proto: "tcp", Username: "test", Password: "ephemeral"}
			var ready atomic.Bool
			c, err := openvpn.New(cfg, func(int) bool { return true }, func(code string) {
				if code == "CONNECTED" {
					ready.Store(true)
				}
			})
			check(t, err)
			defer c.Close()
			done := make(chan error, 1)
			go func() {
				conn, err := c.DialContext(t.Context(), "tcp", "10.77.0.1:7341")
				if conn != nil {
					conn.Close()
				}
				done <- err
			}()
			peer, err := ln.AcceptTCP()
			check(t, err)
			defer peer.Close()
			check(t, peer.SetDeadline(time.Now().Add(3*time.Second)))
			initial := make([]byte, 3)
			_, err = io.ReadFull(peer, initial)
			check(t, err)
			if len(tc.reply) > 0 {
				_, err = peer.Write(tc.reply)
				check(t, err)
			}
			select {
			case err := <-done:
				if err == nil || tc.name == "silence" {
					t.Fatal("premature completion")
				}
			case <-time.After(150 * time.Millisecond):
			}
			start := time.Now()
			check(t, c.Close())
			check(t, peer.SetReadDeadline(start.Add(500*time.Millisecond)))
			_, err = io.Copy(io.Discard, peer)
			if e, ok := err.(net.Error); ok && e.Timeout() {
				t.Fatal("physical handshake socket was not closed")
			}
			if ready.Load() {
				t.Fatal("unauthenticated connection reported ready")
			}
		})
	}
}

// Exercise the exact password-authenticated verification inbound used by Android.
// The catch-all deliberately drops traffic. Only the selected OpenVPN outbound
// can reach the virtual echo service, whose name is resolved inside the session.
func TestOpenVPNVerifiedSocksRoute(t *testing.T) {
	verifySocksRoute(t, serveVPN(t, "tcp"))
}

func verifySocksRoute(t *testing.T, s testVPN) {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	check(t, err)
	port := l.Addr().(*net.TCPAddr).Port
	check(t, l.Close())
	nonce := make([]byte, 24)
	_, err = rand.Read(nonce)
	check(t, err)
	token := hex.EncodeToString(nonce)
	config, err := json.Marshal(map[string]any{
		"log": map[string]string{"loglevel": "none"}, "stats": map[string]any{},
		"policy": map[string]any{"system": map[string]bool{"statsInboundUplink": true, "statsInboundDownlink": true}},
		"inbounds": []any{map[string]any{"tag": "verifier-in", "listen": "127.0.0.1", "port": port, "protocol": "socks",
			"settings": map[string]any{"auth": "password", "udp": false, "accounts": []any{map[string]string{"user": "verify", "pass": token}}}}},
		"outbounds": []any{map[string]string{"tag": "blocked", "protocol": "blackhole"},
			map[string]any{"tag": "selected", "protocol": "openvpn", "settings": s.cfg}},
		"routing": map[string]any{"rules": []any{map[string]any{"type": "field", "inboundTag": []string{"verifier-in"}, "outboundTag": "selected"}}},
	})
	check(t, err)
	check(t, vortexcoreStart(bytes.NewReader(config), -1))
	defer vortexcoreStop()
	_, _, initialUp, initialDown, valid := trafficStats()
	if !valid || initialUp != 0 || initialDown != 0 {
		t.Fatal("incorrect initial stats")
	}
	if os.Getenv("VORTEX_TEST_VERIFIER") == "1" {
		// The Java probe uses the same verifier-only routing and the dynamic
		// test CA. No private key or server password leaves the test process.
		check(t, json.NewEncoder(os.Stdout).Encode(map[string]any{
			"token": token, "port": port, "ca": string(s.ca),
		}))
		cmd := bufio.NewScanner(os.Stdin)
		if !cmd.Scan() || cmd.Text() != "stats" {
			t.Fatal("missing verifier stats request")
		}
		up, down, vu, vd, valid := trafficStats()
		if !valid || vu <= 0 || vd <= 0 || vu != up || vd != down {
			t.Fatal("unverified traffic")
		}
		fmt.Printf("stats_resp %d %d %d %d\n", up, down, vu, vd)
		// Stay alive until the Java test finishes its negative checks.
		if !cmd.Scan() || cmd.Text() != "stop" {
			t.Fatal("missing verifier stop")
		}
		return
	}
	dialer, err := proxy.SOCKS5("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)),
		&proxy.Auth{User: "verify", Password: token}, &net.Dialer{Timeout: 5 * time.Second})
	check(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	conn, err := dialer.(proxy.ContextDialer).DialContext(ctx, "tcp", "echo.test:7341")
	check(t, err)
	check(t, conn.SetDeadline(time.Now().Add(10*time.Second)))
	const size = 16385
	check(t, exchangeVPN(conn, size))
	// CounterConnection adds bytes after Write returns. The loopback reader
	// can finish before the writer gets scheduled to record its final chunk.
	up, down, vu, vd, valid := trafficStats()
	deadline := time.Now().Add(time.Second)
	for valid && up == vu && down == vd && (vu < size || vd < size) && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
		up, down, vu, vd, valid = trafficStats()
	}
	if !valid || vu < size || vd < size || up != vu || down != vd {
		t.Fatalf("incorrect verifier traffic: %d %d %d %d", up, down, vu, vd)
	}
}

// A failed Android socket protection callback must prevent the kernel dial,
// including UDP ListenPacket. A refused local destination cannot satisfy this test.
func TestOutboundProtectionFailureClosesDial(t *testing.T) {
	rejected := errors.New("test socket protection refused")
	old := internet.Controllers
	internet.Controllers = []func(string, string, syscall.RawConn) error{
		func(string, string, syscall.RawConn) error { return rejected },
	}
	defer func() { internet.Controllers = old }()
	for _, network := range []xnet.Network{xnet.Network_TCP, xnet.Network_UDP} {
		dest := xnet.Destination{Network: network, Address: xnet.LocalHostIP, Port: 7341}
		conn, err := new(internet.DefaultSystemDialer).Dial(t.Context(), nil, dest, nil)
		if conn != nil {
			conn.Close()
		}
		if !errors.Is(err, rejected) {
			t.Fatalf("%v did not propagate socket protection failure: %v", network, err)
		}
	}
}

// Exercise a sustained full-duplex transfer on a single authenticated session,
// then reuse it for short interactive round trips. Verify every byte.
func TestOpenVPNBulkRoundTrip(t *testing.T) {
	for _, proto := range []string{"tcp", "udp"} {
		t.Run(proto, func(t *testing.T) {
			server := serveVPN(t, proto)
			client, err := openvpn.New(server.cfg, func(fd int) bool { return fd >= 0 }, func(string) {})
			check(t, err)
			defer client.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
			defer cancel()
			conn, err := client.DialContext(ctx, "tcp", "echo.test:7341")
			check(t, err)
			defer conn.Close()
			check(t, conn.SetDeadline(time.Now().Add(25*time.Second)))
			data := make([]byte, 4<<20)
			reply := make([]byte, len(data))
			_, err = rand.Read(data)
			check(t, err)
			for r := 0; r < 3; r++ {
				start := time.Now()
				done := make(chan error, 1)
				go func() { _, err := io.Copy(conn, bytes.NewReader(data)); done <- err }()
				_, err = io.ReadFull(conn, reply)
				check(t, err)
				check(t, <-done)
				elapsed := time.Since(start)
				if !bytes.Equal(data, reply) {
					t.Fatal("bulk echo content changed")
				}
				t.Logf("bulk %s %d %.2f MiB/s", proto, r, 4/elapsed.Seconds())
			}
			start := time.Now()
			for i := 0; i < 100; i++ {
				_, err = conn.Write(data[i : i+103])
				check(t, err)
				_, err = io.ReadFull(conn, reply[:103])
				check(t, err)
				if !bytes.Equal(data[i:i+103], reply[:103]) {
					t.Fatal("short echo content changed")
				}
			}
			t.Logf("short %s %d us", proto, time.Since(start).Microseconds()/100)
		})
	}
}
