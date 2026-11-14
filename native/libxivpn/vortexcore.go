package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/xtls/xray-core/core"
	corestats "github.com/xtls/xray-core/features/stats"
	_ "github.com/xtls/xray-core/main/distro/all"
	"github.com/xtls/xray-core/transport/internet"
)

const (
	vortexDefaultSocketBufferBytes = 524288 // 512 KB (matches LocalTunnelEngine.HIGH_SPEED_SOCKET_BUFFER_BYTES)
	vortexTcpKeepIdleSeconds       = 8
	vortexTcpKeepIntvlSeconds      = 4
	vortexTcpKeepCnt               = 3
	vortexTcpUserTimeoutMs         = 20000
	tcpUserTimeoutOpt              = 18 // Linux TCP_USER_TIMEOUT
)

var (
	xrayServer             *core.Instance
	xrayMu                 sync.Mutex
	registerControllerOnce sync.Once
	xrayStats              corestats.Manager
)

func vortexcoreVersion() string {
	return "VortexCore (" + strings.Join(core.VersionStatement(), " | ") + ")"
}

func resolveDnsServers() []string {
	defaults := []string{"8.8.8.8:53", "1.1.1.1:53", "8.8.4.4:53", "9.9.9.9:53"}
	raw := strings.TrimSpace(os.Getenv("VORTEX_DNS_SERVERS"))
	if raw == "" {
		return defaults
	}
	seen := make(map[string]bool)
	var result []string
	for _, part := range strings.Split(raw, ",") {
		entry := strings.TrimSpace(part)
		if entry == "" {
			continue
		}
		entry = strings.TrimPrefix(entry, "tcp://")
		entry = strings.TrimPrefix(entry, "udp://")
		if !strings.Contains(entry, ":") {
			entry = entry + ":53"
		}
		if !seen[entry] {
			seen[entry] = true
			result = append(result, entry)
		}
	}
	for _, d := range defaults {
		if !seen[d] {
			seen[d] = true
			result = append(result, d)
		}
	}
	return result
}

func tuneVortexSocket(fd int, network string) {
	bufSize := vortexDefaultSocketBufferBytes
	if envBuf := strings.TrimSpace(os.Getenv("VORTEX_SOCKET_BUFFER_BYTES")); envBuf != "" {
		if parsed, err := strconv.Atoi(envBuf); err == nil && parsed >= 65536 && parsed <= 4194304 {
			bufSize = parsed
		}
	}
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_SNDBUF, bufSize)
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, bufSize)

	if strings.HasPrefix(network, "tcp") {
		_ = syscall.SetsockoptInt(fd, syscall.IPPROTO_TCP, syscall.TCP_NODELAY, 1)
		_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_KEEPALIVE, 1)
		_ = syscall.SetsockoptInt(fd, syscall.IPPROTO_TCP, syscall.TCP_KEEPIDLE, vortexTcpKeepIdleSeconds)
		_ = syscall.SetsockoptInt(fd, syscall.IPPROTO_TCP, syscall.TCP_KEEPINTVL, vortexTcpKeepIntvlSeconds)
		_ = syscall.SetsockoptInt(fd, syscall.IPPROTO_TCP, syscall.TCP_KEEPCNT, vortexTcpKeepCnt)
		_ = syscall.SetsockoptInt(fd, syscall.IPPROTO_TCP, tcpUserTimeoutOpt, vortexTcpUserTimeoutMs)
	}
}

func vortexcoreStart(config string, tunFd int) error {
	registerControllerOnce.Do(func() {
		log("register vortex socket controllers")

		err := internet.RegisterDialerController(func(network, address string, conn syscall.RawConn) error {
			return conn.Control(func(fd uintptr) {
				tuneVortexSocket(int(fd), network)
				protectFd(fd)
			})
		})
		if err != nil {
			log("failed to register dialer controller: " + err.Error())
		}

		err = internet.RegisterListenerController(func(network, address string, conn syscall.RawConn) error {
			return conn.Control(func(fd uintptr) {
				tuneVortexSocket(int(fd), network)
				protectFd(fd)
			})
		})
		if err != nil {
			log("failed to register listener controller: " + err.Error())
		}

		net.DefaultResolver = &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
				servers := resolveDnsServers()
				var lastErr error
				for _, srv := range servers {
					dialer := &net.Dialer{
						Timeout: 4 * time.Second,
						Control: func(netw, addr string, c syscall.RawConn) error {
							return c.Control(func(fd uintptr) {
								tuneVortexSocket(int(fd), netw)
								protectFd(fd)
							})
						},
					}
					conn, dialErr := dialer.DialContext(ctx, network, srv)
					if dialErr == nil {
						return conn, nil
					}
					lastErr = dialErr
				}
				if lastErr == nil {
					lastErr = fmt.Errorf("no DNS servers available")
				}
				return nil, lastErr
			},
		}
	})

	// Never log plaintext config JSON contents to stderr/logcat to protect server credentials.
	log(fmt.Sprintf("vortexcore start tun_fd=%d config_bytes=%d", tunFd, len(config)))

	_ = os.Setenv("XRAY_TUN_FD", strconv.Itoa(tunFd))

	xrayConfig, err := core.LoadConfig("json", strings.NewReader(config))
	if err != nil {
		log("Failed to start: config parse error: " + err.Error())
		return err
	}

	xrayMu.Lock()
	defer xrayMu.Unlock()

	if xrayServer != nil {
		_ = xrayServer.Close()
		xrayServer = nil
		xrayStats = nil
	}

	instance, err := core.New(xrayConfig)
	if err != nil {
		log("Failed to start: core init error: " + err.Error())
		return err
	}

	s, ok := instance.GetFeature(corestats.ManagerType()).(corestats.Manager)
	if !ok || s == nil {
		_ = instance.Close()
		err = fmt.Errorf("failed to acquire Xray stats manager")
		log("Failed to start: " + err.Error())
		return err
	}

	if err := instance.Start(); err != nil {
		_ = instance.Close()
		log("Failed to start: core start error: " + err.Error())
		return err
	}

	xrayServer = instance
	xrayStats = s
	return nil
}

func vortexcoreStop() {
	xrayMu.Lock()
	defer xrayMu.Unlock()

	if xrayServer != nil {
		err := xrayServer.Close()
		if err != nil {
			log(fmt.Sprintf("vortexcore close error: %v", err.Error()))
		} else {
			log("vortexcore closed cleanly")
		}
		xrayServer = nil
		xrayStats = nil
	}
}

func vortexcoreStats() (int64, int64) {
	xrayMu.Lock()
	s := xrayStats
	running := xrayServer != nil
	xrayMu.Unlock()

	if !running || s == nil {
		return 0, 0
	}

	var up int64
	var down int64

	// Aggregate traffic across primary TUN inbound ("tun-in") and Vortex verification SOCKS5 inbound ("verifier-in")
	for _, tag := range []string{"tun-in", "verifier-in"} {
		if c := s.GetCounter("inbound>>>" + tag + ">>>traffic>>>uplink"); c != nil {
			up += c.Value()
		}
		if c := s.GetCounter("inbound>>>" + tag + ">>>traffic>>>downlink"); c != nil {
			down += c.Value()
		}
	}

	return up, down
}
