//go:build cgo && (android || openvpn)

package openvpn

/*
#cgo android,arm64 LDFLAGS: -L${SRCDIR}/../.ovpn/arm64-v8a
#cgo android,amd64 LDFLAGS: -L${SRCDIR}/../.ovpn/x86_64
#cgo android,arm LDFLAGS: -L${SRCDIR}/../.ovpn/armeabi-v7a
#cgo !android LDFLAGS: -L${SRCDIR}/../.ovpn/host
#cgo LDFLAGS: -lvortexovpn -lssl -lcrypto
#cgo android LDFLAGS: -lc++_static -lc++abi -lunwind -latomic -lm -ldl
#cgo !android LDFLAGS: -lstdc++
#include <stdlib.h>
#include "bridge.h"
*/
import "C"

import (
	"runtime/cgo"
	"unsafe"

	"golang.org/x/sys/unix"
)

func runNative(c *Client, resolved string) {
	cfg := c.config
	h := cgo.NewHandle(c)
	defer h.Delete()
	profile, host, proto := C.CString(cfg.Profile), C.CString(resolved), C.CString(cfg.Proto)
	user, pass := C.CString(cfg.Username), C.CString(cfg.Password)
	defer C.free(unsafe.Pointer(profile))
	defer C.free(unsafe.Pointer(host))
	defer C.free(unsafe.Pointer(proto))
	defer C.free(unsafe.Pointer(user))
	defer C.free(unsafe.Pointer(pass))
	cert := 0
	if cfg.ClientCert {
		cert = 1
	}
	C.vortex_ovpn_run(C.uintptr_t(h), profile, host, C.int(cfg.Port), proto, user, pass, C.int(cert))
}

func client(h C.uintptr_t) *Client { return cgo.Handle(h).Value().(*Client) }

//export vortexProtect
func vortexProtect(h C.uintptr_t, fd C.int) C.int {
	c := client(h)
	if c.ctx.Err() == nil && c.protect(uintptr(fd)) {
		return 1
	}
	return 0
}

//export vortexAttach
func vortexAttach(h C.uintptr_t, ips, resolvers *C.char, mtu C.int) C.int {
	n, fd, err := newTunnelNet(C.GoString(ips), C.GoString(resolvers), int(mtu))
	if err != nil {
		return -1
	}
	if !client(h).setNetwork(n) {
		unix.Close(fd)
		return -1
	}
	return C.int(fd)
}

//export vortexFailure
func vortexFailure(h C.uintptr_t, code C.int) {
	client(h).fail(nativeFailure(code))
}

func nativeFailure(code C.int) SessionFailure {
	switch code {
	case C.VORTEX_OVPN_INVALID_PROFILE:
		return FailureInvalidProfile
	case C.VORTEX_OVPN_LOCAL_CREDENTIALS:
		return FailureLocalCredentials
	case C.VORTEX_OVPN_AUTH_REJECTED:
		return FailureAuthenticationRejected
	case C.VORTEX_OVPN_TLS_VERIFICATION:
		return FailureTLSVerification
	case C.VORTEX_OVPN_CONNECT_TIMEOUT:
		return FailureConnectTimeout
	default:
		return FailureNativeSession
	}
}

//export vortexConnected
func vortexConnected(h C.uintptr_t, ready C.int) {
	client(h).setConnected(ready != 0)
}

//export vortexStopped
func vortexStopped(h C.uintptr_t) C.int {
	if client(h).ctx.Err() != nil {
		return 1
	}
	return 0
}
