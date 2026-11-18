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

// computeDynamicSocketBufferBytes adapts the per-socket SO_SNDBUF / SO_RCVBUF size
// dynamically according to available device RAM and active network type (Wi-Fi vs Cellular).
func computeDynamicSocketBufferBytes(network string) int {
	if envBuf := strings.TrimSpace(os.Getenv("VORTEX_SOCKET_BUFFER_BYTES")); envBuf != "" {
		if parsed, err := strconv.Atoi(envBuf); err == nil && parsed >= vortexMinSocketBufferBytes && parsed <= vortexMaxSocketBufferBytes {
			return parsed
		}
	}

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

	// UDP sockets require half the per-socket reservation of full-window TCP streams
	if strings.HasPrefix(network, "udp") && bufSize > vortexCellularBufferBytes {
		bufSize /= 2
	}
	return bufSize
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
	bufSize := computeDynamicSocketBufferBytes(network)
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
