package openvpn

/*
#include <stdlib.h>
#include "native/bridge.h"
*/
import "C"

import (
	"runtime/cgo"
	"unsafe"

	"golang.org/x/sys/unix"
)

func (c *Client) run() {
	if c.stopped.Load() {
		return
	}
	h := cgo.NewHandle(c)
	defer h.Delete()
	cfg := c.config
	profile := C.CString(cfg.Profile)
	host := C.CString(cfg.Host)
	proto := C.CString(cfg.Proto)
	user := C.CString(cfg.Username)
	pass := C.CString(cfg.Password)
	defer C.free(unsafe.Pointer(profile))
	defer C.free(unsafe.Pointer(host))
	defer C.free(unsafe.Pointer(proto))
	defer C.free(unsafe.Pointer(user))
	defer C.free(unsafe.Pointer(pass))
	C.vortex_ovpn_run(C.uintptr_t(h), profile, host, C.int(cfg.Port), proto, user, pass, boolInt(cfg.ClientCert))
	c.transition("DISCONNECTED")
}

func boolInt(b bool) C.int {
	if b {
		return 1
	}
	return 0
}

//export vortexProtect
func vortexProtect(h C.uintptr_t, fd C.int) C.int {
	c := cgo.Handle(h).Value().(*Client)
	if c.stopped.Load() || fd < 0 {
		return 0
	}
	tuneTransport(int(fd))
	// Java protects the outer socket of a wrapped loopback connection.
	return boolInt(c.config.Wrapped || c.protect(int(fd)))
}

// Kernel keepalives cover an idle outer TCP connection independently of
// OpenVPN control packets. Do not pin TCP windows or override negotiated pings.
func tuneTransport(fd int) {
	kind, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TYPE)
	if err != nil {
		return
	}
	switch kind {
	case unix.SOCK_STREAM:
		_ = unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_NODELAY, 1)
		_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_KEEPALIVE, 1)
		_ = unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_KEEPIDLE, 8)
		_ = unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_KEEPINTVL, 4)
		_ = unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_KEEPCNT, 3)
	case unix.SOCK_DGRAM:
		// Let the OS clamp the request. Do not shrink larger platform queues.
		for _, option := range []int{unix.SO_SNDBUF, unix.SO_RCVBUF} {
			if n, e := unix.GetsockoptInt(fd, unix.SOL_SOCKET, option); e == nil && n < 512*1024 {
				_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, option, 512*1024)
			}
		}
	}
}

//export vortexStopped
func vortexStopped(h C.uintptr_t) C.int {
	return boolInt(cgo.Handle(h).Value().(*Client).stopped.Load())
}

//export vortexAttach
func vortexAttach(h C.uintptr_t, addresses, resolvers *C.char, mtu C.int) C.int {
	c := cgo.Handle(h).Value().(*Client)
	if c.stopped.Load() {
		return -1
	}
	// One IP packet per datagram. OpenVPN owns pair[0], the userspace
	// network stack owns pair[1]. No additional Android VPN is created.
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return -1
	}
	tuneTransport(pair[0])
	tuneTransport(pair[1])
	t, err := newTunnel(pair[1], C.GoString(addresses), C.GoString(resolvers), int(mtu))
	if err != nil || !c.attach(t) {
		unix.Close(pair[0])
		return -1
	}
	return C.int(pair[0])
}

// Translate only known events. Native messages may contain sensitive details.
var reasons = map[C.int]string{
	C.VORTEX_DISCONNECTED:         "DISCONNECTED",
	C.VORTEX_CONNECTED:            "CONNECTED",
	C.VORTEX_RECONNECTING:         "RECONNECTING",
	C.VORTEX_CONFIG_ERROR:         "CONFIG_ERROR",
	C.VORTEX_CREDENTIALS_REQUIRED: "CREDENTIALS_REQUIRED",
	C.VORTEX_AUTH_FAILED:          "AUTH_FAILED",
	C.VORTEX_TLS_FAILED:           "TLS_FAILED",
	C.VORTEX_TIMEOUT:              "TIMEOUT",
	C.VORTEX_TRANSPORT_ERROR:      "TRANSPORT_ERROR",
	C.VORTEX_TUN_FAILED:           "TUN_FAILED",
	C.VORTEX_PROTECT_FAILED:       "PROTECT_FAILED",
}

//export vortexEvent
func vortexEvent(h C.uintptr_t, reason C.int) {
	code, ok := reasons[reason]
	if !ok {
		code = "TRANSPORT_ERROR"
	}
	cgo.Handle(h).Value().(*Client).transition(code)
}
