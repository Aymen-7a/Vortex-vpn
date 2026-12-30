//go:build (android || vortex_hev) && cgo

package hev

/*
#cgo LDFLAGS: -ldl
#include <dlfcn.h>
#include <stdlib.h>

// Load once, from the package's native library directory, with no search
// path fallback. HEV owns process-global state and runs at most once at a time.
static int (*hev_main)(const unsigned char *, unsigned int, int);
static int (*hev_ready)(void);
static void (*hev_quit)(void);

static int load_hev(const char *path) {
    void *lib = dlopen(path, RTLD_LOCAL | RTLD_NOW);
    if (!lib) return 0;
    hev_main = dlsym(lib, "hev_socks5_tunnel_main_from_str");
    hev_ready = dlsym(lib, "vortex_hev_ready");
    hev_quit = dlsym(lib, "hev_socks5_tunnel_quit");
    return hev_main && hev_ready && hev_quit;
}
static int run_hev(const char *data, unsigned int size, int fd) {
    return hev_main((const unsigned char *)data, size, fd);
}
static int is_ready(void) { return hev_ready(); }
static void stop_hev(void) { hev_quit(); }
*/
import "C"

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"
)

var (
	loadLibrary = sync.OnceValue(func() error {
		exe, err := os.Executable()
		if err != nil || !filepath.IsAbs(exe) {
			return errors.New("HEV executable path unavailable")
		}
		path := C.CString(filepath.Join(filepath.Dir(exe), "libhev-socks5-tunnel.so"))
		defer C.free(unsafe.Pointer(path))
		if C.load_hev(path) != 1 {
			return errors.New("HEV library unavailable")
		}
		return nil
	})
	active atomic.Bool
)

type Stack struct {
	FD        int
	MTU       uint32
	Handler   Dispatcher
	OnFailure func()

	mu      sync.Mutex
	relay   *bridge
	done    chan struct{}
	running atomic.Bool
}

// The outer tunnel still has Xray's normal timers. Do not silently impose
// HEV's default five-minute TCP ceiling on quiet application sockets.
func (s *Stack) config() string {
	return fmt.Sprintf(`tunnel:
  mtu: %d
  offload:
    tso: false
    uso: false
    jumbo: false
socks5:
  address: '127.0.0.1'
  port: %d
  username: 'vortex'
  password: '%s'
  pipeline: true
  source-address: true
  udp: tcp
misc:
  log-file: null
  log-level: error
  max-session-count: %d
  tcp-buffer-size: 65536
  connect-timeout: 5000
  tcp-read-write-timeout: 604800000
  udp-copy-buffer-nums: 6
  udp-new-timeout: 15000
  udp-read-write-timeout: 120000
`, s.MTU, s.relay.listener.Addr().(*net.TCPAddr).Port, s.relay.token, maxSessions)
}

func (s *Stack) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.FD < 3 || s.Handler == nil || s.MTU < 1280 || s.MTU > 1500 {
		return errors.New("invalid HEV TUN settings")
	}
	if err := loadLibrary(); err != nil {
		return err
	}
	if s.done != nil || !active.CompareAndSwap(false, true) {
		return errors.New("HEV already active")
	}
	b, err := listen(s.Handler)
	if err != nil {
		active.Store(false)
		return err
	}
	s.relay = b
	s.done = make(chan struct{})
	go func() {
		_ = b.serve()
		s.failed()
	}()
	go func() {
		cfg := s.config()
		ptr := C.CString(cfg)
		C.run_hev(ptr, C.uint(len(cfg)), C.int(s.FD))
		C.free(unsafe.Pointer(ptr))
		close(s.done)
		s.failed()
	}()
	tick := time.NewTicker(2 * time.Millisecond)
	defer tick.Stop()
	timeout := time.NewTimer(5 * time.Second)
	defer timeout.Stop()
	for {
		select {
		case <-s.done:
			return errors.New("HEV startup failed")
		case <-timeout.C:
			return errors.New("HEV startup timed out")
		case <-tick.C:
			if C.is_ready() != 0 {
				s.running.Store(true)
				return nil
			}
		}
	}
}

// A dead TUN must never leave the verifier running against a healthy outbound.
func (s *Stack) failed() {
	s.mu.Lock()
	live := s.running.Swap(false)
	s.mu.Unlock()
	if live && s.OnFailure != nil {
		s.OnFailure()
	}
}

func (s *Stack) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.relay == nil {
		return nil
	}
	s.running.Store(false)
	s.relay.close()
	select {
	case <-s.done:
	default:
		C.stop_hev()
	}
	select {
	case <-s.done:
		s.relay = nil
		active.Store(false)
		return nil
	case <-time.After(5 * time.Second):
		return errors.New("HEV shutdown timed out")
	}
}
