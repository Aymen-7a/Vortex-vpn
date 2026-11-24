package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/miekg/dns"
	"github.com/xtls/xray-core/core"
	corestats "github.com/xtls/xray-core/features/stats"
	_ "github.com/xtls/xray-core/main/distro/all"
	"github.com/xtls/xray-core/transport/internet"
)

const (
	vortexLowRamSocketBufferBytes  = 131072  // 128 KB (low RAM / constrained cellular)
	vortexCellularBufferBytes      = 262144  // 256 KB (standard cellular / moderate RAM)
	vortexDefaultSocketBufferBytes = 524288  // 512 KB (standard Wi-Fi / balanced RAM)
	vortexHighRamWifiBufferBytes   = 1048576 // 1 MB (high RAM >= 6 GB + Wi-Fi)
	vortexMinSocketBufferBytes     = 65536   // 64 KB floor
	vortexMaxSocketBufferBytes     = 4194304 // 4 MB ceiling
	vortexTcpKeepIdleSeconds       = 8
	vortexTcpKeepIntvlSeconds      = 4
	vortexTcpKeepCnt               = 3
	vortexTcpUserTimeoutMs         = 20000
	tcpUserTimeoutOpt              = 18 // Linux TCP_USER_TIMEOUT
	bootstrapDNSFallbackDelay      = time.Second
	bootstrapDNSFinalTimeout       = 4 * time.Second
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

// detectSystemRamStatsMB returns (totalRamMB, availRamMB) using syscall.Sysinfo
// with a fallback to /proc/meminfo so Go sockets adapt dynamically to device memory pressure.
func detectSystemRamStatsMB() (uint64, uint64) {
	var info syscall.Sysinfo_t
	if err := syscall.Sysinfo(&info); err == nil && info.Totalram > 0 {
		unit := uint64(info.Unit)
		if unit == 0 {
			unit = 1
		}
		totalMB := (uint64(info.Totalram) * unit) / (1024 * 1024)
		availBytes := (uint64(info.Freeram) + uint64(info.Bufferram)) * unit
		availMB := availBytes / (1024 * 1024)
		return totalMB, availMB
	}
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 4096, 1024
	}
	var totalKB, availKB uint64
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		if fields[0] == "MemTotal:" {
			totalKB, _ = strconv.ParseUint(fields[1], 10, 64)
		} else if fields[0] == "MemAvailable:" {
			availKB, _ = strconv.ParseUint(fields[1], 10, 64)
		}
	}
	if totalKB == 0 {
		return 4096, 1024
	}
	return totalKB / 1024, availKB / 1024
}

func configuredSocketBufferBytes() int {
	if envBuf := strings.TrimSpace(os.Getenv("VORTEX_SOCKET_BUFFER_BYTES")); envBuf != "" {
		if parsed, err := strconv.Atoi(envBuf); err == nil && parsed >= vortexMinSocketBufferBytes && parsed <= vortexMaxSocketBufferBytes {
			return parsed
		}
	}
	return 0
}

// computeDynamicSocketBufferBytes sizes UDP queues based on device memory and network type.
func computeDynamicSocketBufferBytes() int {
	totalMB, availMB := detectSystemRamStatsMB()
	netType := strings.ToLower(strings.TrimSpace(os.Getenv("VORTEX_NETWORK_TYPE")))
	isCellular := strings.Contains(netType, "cell") || strings.Contains(netType, "mobile") || strings.Contains(netType, "lte") || strings.Contains(netType, "nr")
	isWifiOrEthernet := strings.Contains(netType, "wifi") || strings.Contains(netType, "wi-fi") || strings.Contains(netType, "eth")

	var bufSize int
	switch {
	case totalMB <= 2048 || (availMB > 0 && availMB < 384):
		// Low-RAM device (<= 2 GB) or high memory pressure (< 384 MB free): conserve kernel sk_buff memory
		bufSize = vortexLowRamSocketBufferBytes
	case isCellular:
		// Cellular network: avoid bufferbloat while preserving responsive throughput
		if totalMB >= 4096 && availMB >= 768 {
			bufSize = vortexCellularBufferBytes
		} else {
			bufSize = vortexLowRamSocketBufferBytes
		}
	case isWifiOrEthernet:
		// High-bandwidth Wi-Fi / Ethernet: scale up only when ample RAM is available
		if totalMB >= 6144 && availMB >= 1536 {
			bufSize = vortexHighRamWifiBufferBytes
		} else {
			bufSize = vortexDefaultSocketBufferBytes
		}
	default:
		if totalMB <= 3072 || (availMB > 0 && availMB < 640) {
			bufSize = vortexCellularBufferBytes
		} else {
			bufSize = vortexDefaultSocketBufferBytes
		}
	}

	if bufSize > vortexCellularBufferBytes {
		bufSize /= 2
	}
	return bufSize
}

type bootstrapDNSServer struct {
	network string
	address string
}

func resolveDnsServers() []bootstrapDNSServer {
	raw := strings.TrimSpace(os.Getenv("VORTEX_DNS_SERVERS"))
	if raw == "" {
		raw = "8.8.8.8,1.1.1.1,8.8.4.4,9.9.9.9"
	}
	seen := make(map[bootstrapDNSServer]bool)
	var result []bootstrapDNSServer
	for _, part := range strings.Split(raw, ",") {
		entry := strings.TrimSpace(part)
		network := "udp"
		if scheme, address, ok := strings.Cut(entry, "://"); ok {
			network, entry = strings.ToLower(scheme), address
		}
		if network != "udp" && network != "tcp" {
			continue
		}
		addr, err := netip.ParseAddrPort(entry)
		if err != nil {
			// Bootstrap resolvers use numeric addresses to avoid recursive resolution.
			ip, parseErr := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(entry, "["), "]"))
			if parseErr != nil {
				continue
			}
			addr = netip.AddrPortFrom(ip, 53)
		}
		server := bootstrapDNSServer{network: network, address: addr.String()}
		if addr.Port() != 0 && !seen[server] {
			seen[server] = true
			result = append(result, server)
		}
	}
	return result
}

func newBootstrapResolver(servers []bootstrapDNSServer) *net.Resolver {
	dialer := &net.Dialer{
		Control: func(network, address string, conn syscall.RawConn) error {
			return conn.Control(func(fd uintptr) {
				tuneVortexSocket(int(fd), network)
				protectFd(fd)
			})
		},
	}
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			// A connected UDP socket cannot tell us whether a resolver answered.
			// Run failover on the DNS exchange and use the stream framing supported by net.Resolver.
			client, pipe := net.Pipe()
			go func() {
				defer pipe.Close()
				stop := context.AfterFunc(ctx, func() { _ = pipe.Close() })
				defer stop()
				conn := &dns.Conn{Conn: pipe}
				request, err := conn.ReadMsg()
				if err != nil {
					return
				}
				response := exchangeBootstrapDNS(ctx, dialer, servers, request)
				if response != nil {
					_ = conn.WriteMsg(response)
				}
			}()
			return client, nil
		},
	}
}

func exchangeBootstrapDNS(ctx context.Context, dialer *net.Dialer, servers []bootstrapDNSServer, request *dns.Msg) *dns.Msg {
	var lastResponse *dns.Msg
	for i, server := range servers {
		if ctx.Err() != nil {
			break
		}
		timeout := bootstrapDNSFallbackDelay
		if i == len(servers)-1 {
			timeout = bootstrapDNSFinalTimeout
		}
		attemptCtx, cancel := context.WithTimeout(ctx, timeout)
		client := dns.Client{Net: server.network, Dialer: dialer}
		response, _, err := client.ExchangeContext(attemptCtx, request, server.address)
		if err == nil && response.Truncated && server.network == "udp" {
			client.Net = "tcp"
			response, _, err = client.ExchangeContext(attemptCtx, request, server.address)
		}
		cancel()
		if err != nil || !response.Response || response.Truncated ||
			len(request.Question) != 1 || len(response.Question) != 1 {
			continue
		}
		q, answer := request.Question[0], response.Question[0]
		if q.Qtype != answer.Qtype || q.Qclass != answer.Qclass || !strings.EqualFold(q.Name, answer.Name) {
			continue
		}
		if response.Rcode == dns.RcodeSuccess || response.Rcode == dns.RcodeNameError {
			return response
		}
		lastResponse = response
	}
	return lastResponse
}

func sendProtectRequest(conn *net.UnixConn, fd int) error {
	payload := []byte("protect\n")
	rights := syscall.UnixRights(fd)
	n, oobn, err := conn.WriteMsgUnix(payload, rights, nil)
	if err == nil && (n != len(payload) || oobn != len(rights)) {
		return io.ErrShortWrite
	}
	return err
}

func tuneVortexSocket(fd int, network string) {
	bufSize := configuredSocketBufferBytes()
	if bufSize == 0 && strings.HasPrefix(network, "udp") {
		bufSize = computeDynamicSocketBufferBytes()
	}
	// An explicit SO_RCVBUF disables Linux TCP receive-window autotuning.
	if bufSize > 0 {
		_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_SNDBUF, bufSize)
		_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, bufSize)
	}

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

		net.DefaultResolver = newBootstrapResolver(resolveDnsServers())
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
