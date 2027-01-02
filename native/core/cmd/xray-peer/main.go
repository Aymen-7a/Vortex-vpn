// Command xray-peer supplies loopback-only Xray peers for XrayAcceptPayloadsIntegrationTest.
// One process per case keeps Xray's connection pools and test credentials isolated.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/uuid"
	"github.com/xtls/xray-core/core"
	ob "github.com/xtls/xray-core/features/outbound"
	_ "github.com/xtls/xray-core/main/distro/all"
	"github.com/xtls/xray-core/transport"
)

type object = map[string]any

type request struct {
	Protocol string
	Port     uint16
	Stream   object
	Outer    string
	Separate bool
	Proof    string
}

const (
	preface  = "GET /prelude HTTP/1.1\r\nHost: outer.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
	switched = "HTTP/1.1 101 <b>Payload</b>\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
)

// Terminate authenticated streams in memory. The test server cannot forward
// user traffic to the host, a LAN address or the public Internet.
type echoHandler struct{ proof *proofServer }

func (echoHandler) Start() error                         { return nil }
func (echoHandler) Close() error                         { return nil }
func (echoHandler) Tag() string                          { return "echo" }
func (echoHandler) SenderSettings() *serial.TypedMessage { return nil }
func (echoHandler) ProxySettings() *serial.TypedMessage  { return nil }
func (h echoHandler) Dispatch(ctx context.Context, link *transport.Link) {
	defer common.Close(link.Writer)
	if h.proof != nil {
		h.proof.serve(link)
		return
	}
	_ = buf.Copy(link.Reader, link.Writer)
}

func listen() net.Listener {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	return l
}

// The outer listener strips only the negotiated headers, then forwards raw bytes.
// XHTTP can use multiple physical connections to serve a single exchange.
func relay(front net.Conn, backend net.Addr, accepted *atomic.Int32, outer string) error {
	defer front.Close()
	if encrypted, ok := front.(*tls.Conn); ok {
		if err := encrypted.Handshake(); err != nil {
			return fmt.Errorf("listener TLS: %w", err)
		}
	}
	request, response := preface, switched
	switch outer {
	case "standard":
		request, response = "", ""
	case "multi-port":
		response = "HTTP/1.1 101 Multi Port Proxy\r\nContent-Length: 0\r\n\r\nHTTP/1.1 200 Connection Established\r\n\r\n"
	case "chunked-not-found":
		request = strings.Replace(preface, "outer.test", "inner.test", 1)
		const first = "GET /prelude HTTP/1.1\r\nHost: inner.test\r\n\r\n"
		got := make([]byte, len(first))
		if _, err := io.ReadFull(front, got); err != nil || string(got) != first {
			return errors.New("wrong initial resource request")
		}
		const start = "<html><head><title>404 Not Found</title></head><body>"
		const end = "<center><h1>404 Not Found</h1></center><hr><center>test</center></body></html>"
		if _, err := fmt.Fprintf(front, "HTTP/1.1 404 Not Found\r\nConnection: keep-alive\r\n"+
			"Content-Type: text/html; charset=utf-8\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n%x\r\n%s\r\n0\r\n\r\n",
			len(start), start, len(end), end); err != nil {
			return err
		}
	case "staged-409", "staged-200", "separate-resources", "resource-page", "directory-page", "directory-redirect":
		first := "GET /first HTTP/1.1\r\nHost: outer.test\r\n\r\n"
		if outer == "directory-page" || outer == "directory-redirect" {
			first = strings.Replace(first, "outer.test", "info.test", 1)
			request = strings.Replace(request, "outer.test", "127.0.0.1", 1)
		} else if outer == "separate-resources" || outer == "resource-page" {
			first = strings.Replace(first, "outer.test", "127.0.0.1", 1)
			request = strings.Replace(request, "outer.test", "127.0.0.1", 1)
		}
		got := make([]byte, len(first))
		if _, err := io.ReadFull(front, got); err != nil || string(got) != first {
			return errors.New("wrong first header")
		}
		status := "409 Conflict"
		if outer == "staged-200" {
			status = "200 OK"
		} else if outer == "separate-resources" {
			// Only /first is refused. /prelude is a separate, public
			// resource on the same loopback listener.
			status = "403 Forbidden"
		}
		reply := "HTTP/1.1 " + status + "\r\nContent-Length: 3\r\n\r\none"
		if outer == "resource-page" || outer == "directory-page" {
			// A public loopback service shares a persistent listener with
			// an unavailable static page. Each request gets its own reply.
			page := "<html><head><title>403 Forbidden</title></head><body><h1>403 Forbidden</h1></body></html>"
			reply = fmt.Sprintf("HTTP/1.1 403 Forbidden\r\nContent-Type: text/html\r\nContent-Length: %d\r\n\r\n%s", len(page), page)
		} else if outer == "directory-redirect" {
			reply = "HTTP/1.1 301 Moved Permanently\r\nLocation: /unused\r\nContent-Length: 0\r\n\r\n"
			response = "HTTP/1.1 200 Connection established\r\n\r\n"
		}
		if _, err := io.WriteString(front, reply); err != nil {
			return err
		}
	case "http":
		var connect []byte
		b := make([]byte, 1)
		for !bytes.HasSuffix(connect, []byte("\r\n\r\n")) {
			if _, err := io.ReadFull(front, b); err != nil || len(connect) > 4096 {
				return errors.New("incomplete CONNECT")
			}
			connect = append(connect, b[0])
		}
		if !bytes.HasPrefix(connect, []byte("CONNECT inner.test:443 HTTP/1.1\r\nHost: inner.test:443\r\n")) {
			return errors.New("wrong CONNECT destination")
		}
		if _, err := io.WriteString(front, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
			return err
		}
	case "socks5":
		for _, step := range []struct{ want, reply string }{
			{"\x05\x01\x00", "\x05\x00"},
			{"\x05\x01\x00\x03\x0ainner.test\x01\xbb", "\x05\x00\x00\x01\x7f\x00\x00\x01\x01\xbb"},
		} {
			got := make([]byte, len(step.want))
			if _, err := io.ReadFull(front, got); err != nil || string(got) != step.want {
				return errors.New("wrong SOCKS5 handshake")
			}
			if _, err := io.WriteString(front, step.reply); err != nil {
				return err
			}
		}
	case "legacy":
		request = "GET /first HTTP/1.1\r\nHost: outer.test\r\n\r\nGET /outlet/ HTTP/1.1\r\nHost: outer.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
		response = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n" + switched
	}
	header := make([]byte, len(request))
	if _, err := io.ReadFull(front, header); err != nil || string(header) != request {
		return errors.New("wrong or incomplete outer header")
	}
	inner, err := net.Dial(backend.Network(), backend.String())
	if err != nil {
		return err
	}
	defer inner.Close()
	if _, err := io.WriteString(front, response); err != nil {
		return err
	}
	accepted.Add(1)
	go io.Copy(inner, front)
	_, _ = io.Copy(front, inner)
	return nil
}

func start(config object) (*core.Instance, error) {
	config["log"] = object{"loglevel": "error"}
	b, err := json.Marshal(config)
	if err != nil {
		return nil, err
	}
	return core.StartInstance("json", b)
}

func serverTransport(client object) (object, error) {
	transport := object{"network": client["network"], "security": client["security"]}
	path := object{"path": "/inner", "host": "inner.test"}
	switch client["network"] {
	case "ws":
		transport["wsSettings"] = path
	case "httpupgrade":
		transport["httpupgradeSettings"] = path
	case "grpc":
		transport["grpcSettings"] = object{"serviceName": "Tunnel"}
	case "xhttp":
		transport["xhttpSettings"] = path
	case "tcp", "raw":
	default:
		return nil, errors.New("unsupported transport")
	}
	if client["security"] == "tls" {
		tls, ok := client["tlsSettings"].(object)
		if !ok || tls["serverName"] != "inner.test" || tls["allowInsecure"] == true {
			return nil, errors.New("missing or insecure inner TLS configuration")
		}
		pair, err := cert.Generate(nil, cert.DNSNames("inner.test"))
		if err != nil {
			return nil, err
		}
		der, key := pair.ToPEM()
		pem := strings.Split(string(der), "\n")
		transport["tlsSettings"] = object{
			"alpn": tls["alpn"], "rejectUnknownSni": true,
			"certificates": []object{{"certificate": pem, "key": strings.Split(string(key), "\n")}},
		}
		// Only this test process trusts its ephemeral certificate.
		tls["disableSystemRoot"] = true
		tls["certificates"] = []object{{"certificate": pem, "usage": "verify"}}
		if x, ok := client["xHttpSettings"].(object); ok {
			extra, _ := x["extra"].(object)
			down, _ := extra["downloadSettings"].(object)
			if down == nil {
				down, _ = x["downloadSettings"].(object)
			}
			if down != nil {
				cfg, ok := down["tlsSettings"].(object)
				if !ok || cfg["serverName"] != "inner.test" || cfg["allowInsecure"] == true {
					return nil, errors.New("bad downlink TLS")
				}
				cfg["disableSystemRoot"] = true
				cfg["certificates"] = tls["certificates"]
			}
		}
	}
	return transport, nil
}

func run() error {
	proxy := listen()
	defer proxy.Close()
	download := listen()
	defer download.Close()
	// The second port is an independent XHTTP downlink. Java-owned TLS uses
	// a fresh certificate. Only its public part is sent to the test relay.
	var javaTLS object
	var public string
	if os.Getenv("VORTEX_TEST_PROXY_TLS") == "1" {
		pair, err := cert.Generate(nil, cert.CommonName("outer.test"), cert.DNSNames("outer.test"))
		if err != nil {
			return err
		}
		der, key := pair.ToPEM()
		pem, err := tls.X509KeyPair(der, key)
		if err != nil {
			return err
		}
		outer := &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{pem},
			NextProtos:   []string{"http/1.1"},
			VerifyConnection: func(cs tls.ConnectionState) error {
				if cs.ServerName != "outer.test" {
					return errors.New("wrong listener SNI")
				}
				if cs.NegotiatedProtocol != "http/1.1" {
					return errors.New("wrong listener ALPN")
				}
				return nil
			},
		}
		proxy = tls.NewListener(proxy, outer)
		download = tls.NewListener(download, outer)
		public = " " + base64.StdEncoding.EncodeToString(der)
	} else if os.Getenv("VORTEX_TEST_JAVA_TLS") == "1" {
		pair, err := cert.Generate(nil, cert.DNSNames("inner.test"))
		if err != nil {
			return err
		}
		der, key := pair.ToPEM()
		javaTLS = object{"rejectUnknownSni": true, "certificates": []object{
			{"certificate": strings.Split(string(der), "\n"), "key": strings.Split(string(key), "\n")},
		}}
		public = " " + base64.StdEncoding.EncodeToString(der)
	}
	fmt.Printf("%d %d%s\n", proxy.Addr().(*net.TCPAddr).Port, download.Addr().(*net.TCPAddr).Port, public)
	var req request
	if err := json.NewDecoder(os.Stdin).Decode(&req); err != nil {
		return err
	}
	if req.Port == 0 {
		return errors.New("missing Java tunnel port")
	}
	stream, err := serverTransport(req.Stream)
	if err != nil {
		return err
	}
	if javaTLS != nil {
		if req.Outer != "standard" || req.Stream["security"] != "none" {
			return errors.New("unexpected TLS owner")
		}
		stream["security"] = "tls"
		stream["tlsSettings"] = javaTLS
	}
	token := uuid.New()
	user := object{"id": token.String()}
	inbound := object{"clients": []object{user}}
	outbound := object{"address": "127.0.0.1", "port": req.Port}
	switch req.Protocol {
	case "vless":
		inbound["decryption"] = "none"
		outbound["id"] = user["id"]
		outbound["encryption"] = "none"
	case "vmess":
		outbound["id"] = user["id"]
		outbound["security"] = "auto"
	case "trojan":
		user["password"] = token.String()
		outbound["password"] = token.String()
	default:
		return errors.New("unsupported protocol")
	}
	// A gRPC listener binds asynchronously. An unrelated parallel peer can
	// acquire a probed port before Start, falsely passing the readiness check.
	// Use a per-process abstract socket for the private Linux hop only. The
	// client, Java tunnel, TLS and both message exchanges stay unchanged.
	binding := object{"protocol": req.Protocol, "settings": inbound, "streamSettings": stream}
	var backend net.Addr
	if runtime.GOOS == "linux" && req.Stream["network"] == "grpc" {
		socketID := uuid.New()
		backend = &net.UnixAddr{Name: "@vortex-peer-" + socketID.String(), Net: "unix"}
		binding["listen"] = backend.String()
	} else {
		available := listen()
		backend = available.Addr()
		available.Close()
		binding["listen"] = "127.0.0.1"
		binding["port"] = backend.(*net.TCPAddr).Port
	}
	server, err := start(object{
		"inbounds": []object{binding},
	})
	if err != nil {
		return fmt.Errorf("start inbound: %w", err)
	}
	defer server.Close()
	if req.Stream["network"] == "grpc" {
		// Xray's gRPC listener binds in a goroutine after Start returns.
		// Wait for the loopback test fixture before the single client exchange.
		deadline := time.Now().Add(2 * time.Second)
		for {
			ready, dialErr := net.DialTimeout(backend.Network(), backend.String(), 100*time.Millisecond)
			if dialErr == nil {
				ready.Close()
				break
			}
			if time.Now().After(deadline) {
				return fmt.Errorf("gRPC test listener did not start: %w", dialErr)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	manager := server.GetFeature(ob.ManagerType()).(ob.Manager)
	var proof *proofServer
	if req.Proof != "" {
		proof, err = newProofServer(req.Proof)
		if err != nil {
			return err
		}
	}
	if err := manager.AddHandler(context.Background(), echoHandler{proof}); err != nil {
		return err
	}

	var accepted, downloaded atomic.Int32
	failure := make(chan error, 1)
	serve := func(listener net.Listener, count *atomic.Int32) {
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				if err := relay(c, backend, count, req.Outer); err != nil {
					select {
					case failure <- err:
					default:
					}
				}
			}()
		}
	}
	go serve(proxy, &accepted)
	if req.Separate {
		go serve(download, &downloaded)
	}
	selected := object{"protocol": req.Protocol, "settings": outbound, "streamSettings": req.Stream}
	if proof != nil {
		return proof.verify(selected, &accepted)
	}
	client, err := start(object{"outbounds": []object{selected}})
	if err != nil {
		return fmt.Errorf("start outbound: %w", err)
	}
	defer client.Close()
	dest := xnet.TCPDestination(xnet.DomainAddress("echo.test"), 7341)
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- exchange(ctx, client, dest)
	}()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case err := <-failure:
		return err
	case err := <-done:
		if err != nil {
			return err
		}
		if accepted.Load() == 0 || (req.Separate && downloaded.Load() == 0) {
			return errors.New("traffic did not use Java tunnel")
		}
		fmt.Println("OK", strconv.Itoa(int(accepted.Load())))
		return nil
	}
}

func exchange(ctx context.Context, client *core.Instance, dest xnet.Destination) error {
	c, err := core.Dial(ctx, client, dest)
	if err != nil {
		return err
	}
	defer c.Close()
	for _, size := range []int{257, 32771} {
		msg := make([]byte, size)
		rand.Read(msg)
		if _, err := c.Write(msg); err != nil {
			return err
		}
		reply := make([]byte, len(msg))
		if _, err := io.ReadFull(c, reply); err != nil {
			return err
		}
		if !bytes.Equal(msg, reply) {
			return errors.New("corrupted response")
		}
	}
	return nil
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "Xray peer:", err)
		os.Exit(1)
	}
}
