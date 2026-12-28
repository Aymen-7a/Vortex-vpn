//go:build android || vortex_hev

package main

import (
	"errors"
	"os"
	"strconv"

	"github.com/xtls/xray-core/proxy/tun"
	"vortexcore/hev"
)

func init() {
	tun.PlatformStack = func(cfg *tun.Config, h tun.ConnectionHandler) (tun.Stack, error) {
		fd, err := strconv.Atoi(os.Getenv("XRAY_TUN_FD"))
		if err != nil || fd < 3 || cfg.Name != "xray0" {
			return nil, errors.New("invalid Android TUN descriptor")
		}
		// The Android process supervisor owns reconnection. Stop this process if
		// the packet loop or its local relay dies while the TUN is still in use.
		return &hev.Stack{FD: fd, MTU: cfg.MTU, Handler: h, OnFailure: func() { os.Exit(1) }}, nil
	}
}
