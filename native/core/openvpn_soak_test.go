//go:build interop && soak && linux && !android

package main

import (
	"bytes"
	"context"
	"io"
	"sync/atomic"
	"testing"
	"time"
	"vortexcore/openvpn"
)

// Supplementary hour-long test. Each application stream is completely quiet
// until its deadline; only the real OpenVPN session runs its own keepalives.
func TestOpenVPNIdleChannels(t *testing.T) {
	server := serveVPN(t, "tcp")
	var ready, changes atomic.Int32
	client, err := openvpn.New(server.cfg, func(fd int) bool { return fd >= 0 }, func(code string) {
		if code == "CONNECTED" {
			ready.Add(1)
		} else {
			changes.Add(1)
		}
	})
	check(t, err)
	t.Cleanup(func() { client.Close() })
	for _, idle := range []time.Duration{15 * time.Minute, 30 * time.Minute, time.Hour} {
		t.Run(idle.String(), func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(t.Context(), idle+30*time.Second)
			defer cancel()
			c, err := client.DialContext(ctx, "tcp", "echo.test:7341")
			check(t, err)
			defer c.Close()
			exchange := func(what string) {
				t.Helper()
				msg := []byte(idle.String() + what)
				check(t, c.SetDeadline(time.Now().Add(5*time.Second)))
				_, err := c.Write(msg)
				check(t, err)
				reply := make([]byte, len(msg))
				_, err = io.ReadFull(c, reply)
				check(t, err)
				if !bytes.Equal(msg, reply) {
					t.Fatal("data mismatch")
				}
				check(t, c.SetDeadline(time.Time{}))
			}
			exchange("before")
			timer := time.NewTimer(idle)
			defer timer.Stop()
			select {
			case <-ctx.Done():
				t.Fatal("session interrupted")
			case <-timer.C:
			}
			exchange("after")
			if ready.Load() != 1 || changes.Load() != 0 {
				t.Fatal("session changed during idle")
			}
		})
	}
}
