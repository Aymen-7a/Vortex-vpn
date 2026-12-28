package main

import (
	"bufio"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sync/atomic"

	"github.com/xtls/xray-core/common/net/cnc"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
	"github.com/xtls/xray-core/common/uuid"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/transport"
)

// A private endpoint behind the authenticated test inbound. No public probe
// address is resolved or contacted, even for the failed identity check.
type proofServer struct {
	config *tls.Config
	public string
	reply  string
}

func newProofServer(mode string) (*proofServer, error) {
	pair, err := cert.Generate(nil, cert.CommonName("proof.test"), cert.DNSNames("proof.test"))
	if err != nil {
		return nil, err
	}
	der, key := pair.ToPEM()
	identity, err := tls.X509KeyPair(der, key)
	if err != nil {
		return nil, err
	}
	reply := "204 No Content"
	if mode == "unexpected" {
		reply = "200 OK"
	}
	return &proofServer{
		config: &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{identity}},
		public: base64.StdEncoding.EncodeToString(der), reply: reply,
	}, nil
}

func (p *proofServer) serve(link *transport.Link) {
	wire := cnc.NewConnection(cnc.ConnectionInputMulti(link.Writer), cnc.ConnectionOutputMulti(link.Reader))
	secure := tls.Server(wire, p.config)
	defer secure.Close()
	reader := bufio.NewReader(secure)
	for {
		req, err := http.ReadRequest(reader)
		if err != nil {
			return
		}
		req.Body.Close()
		if req.Method != "GET" || req.URL.Path != "/generate_204" || req.Host != "proof.test" {
			return
		}
		how := "keep-alive"
		if req.Close {
			how = "close"
		}
		if _, err := io.WriteString(secure, "HTTP/1.1 "+p.reply+"\r\nConnection: "+how+"\r\nContent-Length: 0\r\n\r\n"); err != nil || req.Close {
			return
		}
	}
}

// Use the actual authenticated Xray SOCKS inbound and its counters. Only the
// test harness sees the per-process loopback token and public test certificate.
func (p *proofServer) verify(selected object, accepted *atomic.Int32) error {
	slot := listen()
	port := slot.Addr().(*net.TCPAddr).Port
	slot.Close()
	id := uuid.New()
	token := id.String()
	selected["tag"] = "selected"
	client, err := start(object{
		"stats":  object{},
		"policy": object{"system": object{"statsInboundUplink": true, "statsInboundDownlink": true}},
		"inbounds": []object{{"tag": "verifier-in", "listen": "127.0.0.1", "port": port, "protocol": "socks",
			"settings": object{"auth": "password", "udp": false, "accounts": []object{{"user": "verify", "pass": token}}}}},
		"outbounds": []object{{"tag": "blocked", "protocol": "blackhole"}, selected},
		"routing":   object{"rules": []object{{"type": "field", "inboundTag": []string{"verifier-in"}, "outboundTag": "selected"}}},
	})
	if err != nil {
		return err
	}
	defer client.Close()
	counters := client.GetFeature(stats.ManagerType()).(stats.Manager)
	read := func(direction string) int64 {
		if c := counters.GetCounter("inbound>>>verifier-in>>>traffic>>>" + direction); c != nil {
			return c.Value()
		}
		return 0
	}
	fmt.Println("local", port, token, p.public)
	commands := bufio.NewScanner(os.Stdin)
	for commands.Scan() {
		switch commands.Text() {
		case "stats":
			fmt.Println("stats", read("uplink"), read("downlink"))
		case "stop":
			if read("uplink") == 0 || read("downlink") == 0 || accepted.Load() == 0 {
				return errors.New("incomplete probe traffic")
			}
			fmt.Println("OK", accepted.Load())
			return nil
		default:
			return errors.New("unexpected test command")
		}
	}
	return errors.New("missing probe result")
}
