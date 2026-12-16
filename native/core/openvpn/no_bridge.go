//go:build !cgo || (!android && !openvpn)

package openvpn

// Host-only smoke tests without the native library must fail closed.
func runNative(*Client, Config) {}
