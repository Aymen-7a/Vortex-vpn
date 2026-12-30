//go:build interop && linux && !android

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"golang.org/x/crypto/ssh"
	"io"
	"net"
	"os"
	"time"
)

// A one-process, loopback-only SSH echo endpoint for the JVM tests. It never
// opens a destination socket or provides a shell.
func serveSSH(mode string) error {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer listener.Close()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		return err
	}
	pass := make([]byte, 24)
	if _, err = rand.Read(pass); err != nil {
		return err
	}
	password := hex.EncodeToString(pass)
	config := &ssh.ServerConfig{PasswordCallback: func(c ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
		if mode == "staged-reject" {
			_, _ = io.WriteString(os.Stdout, "SSH_PASSWORD_REQUEST\n")
		}
		if mode == "reject" || mode == "staged-reject" || c.User() != "loopback" || string(p) != password {
			return nil, errors.New("invalid test credentials")
		}
		return nil, nil
	}}
	if mode == "interactive" {
		config.PasswordCallback = nil
		config.KeyboardInteractiveCallback = func(c ssh.ConnMetadata, challenge ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
			answers, err := challenge(c.User(), "", []string{"Password: "}, []bool{false})
			if err != nil || c.User() != "loopback" || len(answers) != 1 || answers[0] != password {
				return nil, errors.New("invalid test response")
			}
			return nil, nil
		}
	}
	config.BannerCallback = func(ssh.ConnMetadata) string {
		if mode == "legacy" {
			return "<html><head><style>b{color:blue}</style></head><body>" +
				"<b>Welcome</b><br>Username: loopback<br>loop<b>back</b><br><a href='https://example.test/'>مرحباً</a>" +
				"<br>كلمة المرور: hidden</body></html>\r\n"
		}
		return "<b>Welcome</b><br>مرحباً\r\n"
	}
	config.AddHostKey(signer)
	if err = json.NewEncoder(os.Stdout).Encode(map[string]any{
		"port":     listener.Addr().(*net.TCPAddr).Port,
		"password": password,
		"hostKey":  ssh.FingerprintSHA256(signer.PublicKey()),
	}); err != nil {
		return err
	}
	// A single authenticated profile can be refused during a short session
	// overlap. The next connection must use the same credentials and host key.
	busy := *config
	busy.PasswordCallback = func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) {
		return nil, errors.New("previous test session is being released")
	}
	go func() {
		for attempt := 1; ; attempt++ {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			if mode == "recover" && attempt == 2 {
				go sshEcho(c, mode, &busy)
			} else {
				go sshEcho(c, mode, config)
			}
		}
	}()
	_, err = io.Copy(io.Discard, os.Stdin)
	return err
}

func sshEcho(c net.Conn, mode string, config *ssh.ServerConfig) {
	defer c.Close()
	limit := 25 * time.Second
	if mode == "legacy" && os.Getenv("VORTEX_CI_IDLE_PROOF") == "true" {
		limit = 7 * time.Minute
	}
	c.SetDeadline(time.Now().Add(limit))
	if mode == "closed" {
		return
	}
	if mode != "direct" && mode != "reject" && mode != "interactive" {
		count := 1
		if mode == "legacy" {
			count = 2
		} else if mode == "staged" || mode == "staged-reject" {
			count = 3
		}
		for range count {
			var header []byte
			b := make([]byte, 1)
			for !bytes.HasSuffix(header, []byte("\r\n\r\n")) {
				if _, err := io.ReadFull(c, b); err != nil || len(header) >= 4096 {
					return
				}
				header = append(header, b[0])
			}
			if mode == "accept" && !bytes.Equal(header, []byte("GET /prelude HTTP/1.1\r\nHost: outer.test\r\n\r\n")) {
				return
			}
		}
		response := "HTTP/1.1 101 <b>Payload</b>\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
		if count == 2 {
			response = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n" + response
		} else if count == 3 {
			// Three independent requests on the local test connection. Only the
			// last one upgrades, with the SSH decision still to come.
			response = "HTTP/1.1 421 Misdirected Request\r\nContent-Length: 0\r\n\r\n" +
				"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n" + response
		}
		if _, err := io.WriteString(c, response); err != nil {
			return
		}
	}
	server, channels, reqs, err := ssh.NewServerConn(c, config)
	if err != nil {
		if mode == "staged-reject" {
			_, _ = io.WriteString(os.Stdout, "SSH_AUTH_END\n")
		}
		return
	}
	defer server.Close()
	go func() {
		for req := range reqs {
			if req.Type == "keepalive@jcraft.com" && req.WantReply {
				_, _ = io.WriteString(os.Stdout, "SSH_KEEPALIVE\n")
			}
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		}
	}()
	for ch := range channels {
		var request struct {
			Host       string
			Port       uint32
			Origin     string
			OriginPort uint32
		}
		if ch.ChannelType() != "direct-tcpip" || ssh.Unmarshal(ch.ExtraData(), &request) != nil ||
			!(((request.Host == "echo.test" || request.Host == "finish.test") && request.Port == 7341) ||
				(request.Host == "dns.test" && request.Port == 53) ||
				(mode == "legacy" && request.Host == "127.0.0.1" && request.Port == 7300)) {
			ch.Reject(ssh.Prohibited, "only the virtual echo service is available")
			continue
		}
		stream, requests, err := ch.Accept()
		if err != nil {
			return
		}
		go ssh.DiscardRequests(requests)
		go func() {
			defer stream.Close()
			switch request.Host {
			case "127.0.0.1":
				virtualGateway(stream)
			case "finish.test":
				data, err := io.ReadAll(io.LimitReader(stream, 2<<20))
				if err == nil {
					_, _ = stream.Write(data)
				}
			case "dns.test":
				// Close after the second query to exercise both reuse and renewal.
				for i := 0; i < 2; i++ {
					var size uint16
					if binary.Read(stream, binary.BigEndian, &size) != nil || size < 12 || size > 4096 {
						return
					}
					query := make([]byte, size)
					if _, err := io.ReadFull(stream, query); err != nil {
						return
					}
					if i == 1 {
						_, _ = io.WriteString(os.Stdout, "SSH_DNS_REUSED\n")
					}
					query[2] |= 128
					if binary.Write(stream, binary.BigEndian, size) != nil {
						return
					}
					if _, err := stream.Write(query); err != nil {
						return
					}
				}
			default:
				_, _ = io.Copy(stream, stream)
			}
		}()
	}
}

// Model two application endpoints on one SSH channel, without opening any
// UDP socket. Delay the first reply until the second request has arrived.
func virtualGateway(stream io.ReadWriter) {
	var frames [2][]byte
	for i := range frames {
		var length uint16
		if binary.Read(stream, binary.LittleEndian, &length) != nil || length < 10 || length > 4096 {
			return
		}
		body := make([]byte, length)
		if _, err := io.ReadFull(stream, body); err != nil {
			return
		}
		addr := net.ParseIP("192.0.2.25").To4()
		flags := byte(2)
		if i == 1 {
			addr = net.ParseIP("2001:db8::23").To16()
			flags |= 8
		}
		pos := 3 + len(addr)
		if body[0] != flags || len(body) <= pos+2 || !bytes.Equal(body[3:pos], addr) ||
			binary.BigEndian.Uint16(body[pos:]) != 443 {
			return
		}
		body[0] &^= 2
		frames[i] = body
	}
	if bytes.Equal(frames[0][1:3], frames[1][1:3]) {
		return
	}
	// A mismatched source port, followed by two replies for IPv6 and
	// one for IPv4. A single write can contain several framed replies.
	wrong := bytes.Clone(frames[0])
	wrong[8] ^= 1
	var buffer bytes.Buffer
	for _, response := range [][]byte{wrong, frames[1], frames[1], frames[0]} {
		binary.Write(&buffer, binary.LittleEndian, uint16(len(response)))
		buffer.Write(response)
	}
	_, _ = io.Copy(stream, &buffer)
}
