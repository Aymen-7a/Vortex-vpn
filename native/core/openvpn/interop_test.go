//go:build openvpn && cgo && !android

package openvpn

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
)

// OpenVPN 2.7's unix: TUN driver executes this helper with a datagram fd.
// There is no host route to these services and no need for root or /dev/net/tun.
func TestOpenVPNPeer(t *testing.T) {
	fd, err := strconv.Atoi(os.Getenv("TUNTAP_SOCKET_FD"))
	if err != nil {
		t.Skip("helper for the local OpenVPN server")
	}
	n, err := attachTunnelNet(fd, "10.77.0.1", "", 1500)
	if err != nil {
		t.Fatal(err)
	}
	defer n.close()
	addr := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{10, 77, 0, 1}), Port: 8042}
	listener, err := gonet.ListenTCP(n.stack, addr, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	echo, err := gonet.DialUDP(n.stack, &addr, nil, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	addr.Port = 53
	names, err := gonet.DialUDP(n.stack, &addr, nil, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer names.Close()
	for _, packetConn := range []net.PacketConn{echo, names} {
		go func(pc net.PacketConn) {
			buf := make([]byte, 2048)
			for {
				count, src, err := pc.ReadFrom(buf)
				if err != nil {
					return
				}
				data := buf[:count]
				if pc == names {
					q := new(dns.Msg)
					if q.Unpack(data) != nil || len(q.Question) != 1 || q.Question[0].Name != "peer.test." {
						continue
					}
					m := new(dns.Msg).SetReply(q)
					m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: "peer.test.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 5}, A: net.IPv4(10, 77, 0, 1)}}
					data, _ = m.Pack()
				}
				_, _ = pc.WriteTo(data, src)
			}
		}(packetConn)
	}
	for {
		c, err := listener.Accept()
		if err != nil {
			return
		}
		go func(conn net.Conn) { defer conn.Close(); _, _ = io.Copy(conn, conn) }(c)
	}
}

func file(t *testing.T, path string, contents []byte, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, contents, mode); err != nil {
		t.Fatal(err)
	}
}

func certificates(t *testing.T) (ca, crt, key []byte) {
	t.Helper()
	generate := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	sign := func(cert, parent *x509.Certificate, public, issuer *ecdsa.PrivateKey) []byte {
		cert.NotBefore = time.Now().Add(-time.Hour)
		cert.NotAfter = time.Now().Add(time.Hour)
		der, err := x509.CreateCertificate(rand.Reader, cert, parent, &public.PublicKey, issuer)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	root, leaf := generate(), generate()
	rootCert := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	serverCert := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "peer.test"}, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, DNSNames: []string{"peer.test"}}
	private, err := x509.MarshalECPrivateKey(leaf)
	if err != nil {
		t.Fatal(err)
	}
	return sign(rootCert, rootCert, root, root), sign(serverCert, rootCert, leaf, root), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: private})
}

func localServer(t *testing.T, transport string) Config {
	t.Helper()
	binary := os.Getenv("OPENVPN_TEST_SERVER")
	if binary == "" {
		t.Skip("set OPENVPN_TEST_SERVER to an OpenVPN 2.7 executable")
	}
	dir := t.TempDir()
	cert, server, private := certificates(t)
	file(t, dir+"/ca.pem", cert, 0600)
	file(t, dir+"/server.pem", server, 0600)
	file(t, dir+"/key.pem", private, 0600)
	secret := make([]byte, 24)
	if _, err := rand.Read(secret); err != nil {
		t.Fatal(err)
	}
	user, pass := "fixture", hex.EncodeToString(secret)
	file(t, dir+"/expected", []byte(user+"\n"+pass+"\n"), 0600)
	file(t, dir+"/verify", []byte("#!/bin/sh\nexec /usr/bin/cmp -s \"$1\" expected\n"), 0700)
	helper, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	file(t, dir+"/peer", []byte(fmt.Sprintf("#!/bin/sh\nexec %q -test.run=^TestOpenVPNPeer$ -test.timeout=90s\n", helper)), 0700)
	var port int
	proto := transport
	if transport == "tcp" {
		tcp, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port = tcp.Addr().(*net.TCPAddr).Port
		tcp.Close()
		proto = "tcp-server"
	} else {
		udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port = udp.LocalAddr().(*net.UDPAddr).Port
		udp.Close()
	}
	cmd := exec.Command(binary, "--local", "127.0.0.1", "--port", strconv.Itoa(port), "--proto", proto,
		"--dev", "tun", "--dev-node", "unix:"+filepath.Join(dir, "peer"), "--disable-dco",
		"--ifconfig-noexec", "--route-noexec", "--script-security", "2", "--topology", "subnet",
		"--server", "10.77.0.0", "255.255.255.0", "--push", "dhcp-option DNS 10.77.0.1",
		"--ca", "ca.pem", "--cert", "server.pem", "--key", "key.pem", "--dh", "none",
		"--verify-client-cert", "none", "--auth-user-pass-verify", dir+"/verify", "via-file",
		"--keepalive", "2", "12", "--verb", "3")
	logPath := dir + "/server.log"
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	cmd.Dir, cmd.Stdout, cmd.Stderr = dir, logFile, logFile
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	logFile.Close()
	t.Cleanup(func() {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		_ = cmd.Wait()
		if t.Failed() {
			data, _ := os.ReadFile(logPath)
			// Test process is loopback-only, but keep credentials out of failures.
			for _, line := range strings.Split(string(data), "\n") {
				if strings.Contains(line, "ERROR") || strings.Contains(line, "Error") || strings.Contains(line, "AUTH_FAILED") || strings.Contains(line, "FAIL") || strings.Contains(line, "Failed") || strings.Contains(line, "failed") {
					t.Log(strings.ReplaceAll(line, pass, "[redacted]"))
				}
			}
		}
	})
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		data, _ := os.ReadFile(logPath)
		if bytes.Contains(data, []byte("Initialization Sequence Completed")) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("server failed to start")
		}
	}
	profile := fmt.Sprintf("client\ndev tun\nremote 127.0.0.1 %d %s\nremote-cert-tls server\nauth-user-pass\n<ca>\n%s</ca>\n", port, transport, cert)
	return Config{Host: "127.0.0.1", Port: uint16(port), Proto: transport, Username: user, Password: pass, Profile: profile}
}

func exchange(t *testing.T, c *Client, network string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	flow, err := c.Dial(ctx, network, "peer.test", 8042)
	if err != nil {
		t.Fatal(err)
	}
	defer flow.Close()
	_ = flow.SetDeadline(time.Now().Add(5 * time.Second))
	sent := make([]byte, 1024)
	if _, err = rand.Read(sent); err != nil {
		t.Fatal(err)
	}
	if _, err = flow.Write(sent); err != nil {
		t.Fatal(err)
	}
	received := make([]byte, len(sent))
	if _, err = io.ReadFull(flow, received); err != nil || !bytes.Equal(received, sent) {
		t.Fatalf("invalid %s echo: %v", network, err)
	}
}

func TestOpenVPNInterop(t *testing.T) {
	for _, transport := range []string{"tcp", "udp"} {
		t.Run(transport, func(t *testing.T) {
			cfg := localServer(t, transport)
			var protections atomic.Int32
			protect := func(uintptr) bool { protections.Add(1); return true }
			c, err := New(cfg, protect)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			exchange(t, c, "tcp")
			time.Sleep(3 * time.Second) // longer than server's ping interval
			exchange(t, c, "udp")
			if c.AuthenticationRejected() {
				t.Fatal("successful OpenVPN session reported rejected credentials")
			}
			if protections.Load() != 1 {
				t.Fatalf("expected one protected outer socket, got %d", protections.Load())
			}
			c.Close()
			if _, err = c.Dial(context.Background(), "tcp", "10.77.0.1", 8042); err == nil {
				t.Fatal("closed client accepted a new stream")
			}
			cfg.Password += "invalid"
			refused, err := New(cfg, protect)
			if err != nil {
				t.Fatal(err)
			}
			defer refused.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
			defer cancel()
			if _, err = refused.wait(ctx); err == nil || ctx.Err() != nil {
				t.Fatal("did not reject invalid credentials")
			}
			if !refused.AuthenticationRejected() {
				t.Fatal("missing explicit OpenVPN AUTH_FAILED event")
			}
		})
	}
}

func TestResetAndHTTPAreNotAuthentication(t *testing.T) {
	for _, reply := range [][]byte{{0, 14, 64, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 0, 0}, []byte("HTTP/1.1 200 OK\r\n\r\n<html>error</html>")} {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := listener.Addr().(*net.TCPAddr).Port
		ca, _, _ := certificates(t)
		config := Config{Host: "127.0.0.1", Port: uint16(port), Proto: "tcp",
			Profile: fmt.Sprintf("client\ndev tun\nremote 127.0.0.1 %d tcp\nremote-cert-tls server\n<ca>\n%s</ca>\n", port, ca)}
		c, err := New(config, func(uintptr) bool { return true })
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		result := make(chan error, 1)
		go func() { _, err := c.wait(ctx); result <- err }()
		_ = listener.(*net.TCPListener).SetDeadline(time.Now().Add(3 * time.Second))
		peer, err := listener.Accept()
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		_ = peer.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err = peer.Read(make([]byte, 128)); err != nil {
			t.Error(err)
		}
		_, _ = peer.Write(reply)
		select {
		case err = <-result:
			if err == nil {
				t.Error("accepted a response without OpenVPN authentication")
			}
		case <-time.After(150 * time.Millisecond):
			c.Close()
			select {
			case err = <-result:
				if err == nil {
					t.Error("closed session was authenticated")
				}
			case <-time.After(500 * time.Millisecond):
				t.Error("stop left dial waiting")
			}
		}
		c.Close()
		if c.AuthenticationRejected() {
			t.Error("transport failure was incorrectly labelled as rejected credentials")
		}
		cancel()
		peer.Close()
		listener.Close()
	}
}
