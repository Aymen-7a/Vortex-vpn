// Package openvpn connects Xray outbounds to OpenVPN 3. Each instance has its
// own layer-3 stack. Only the OpenVPN transport socket leaves the tunnel.
package openvpn

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Host and Port are the physical endpoint. For a wrapped TCP connection this
// is the local relay. Peer authentication still comes from the original profile.
type Config struct {
	Profile    string `json:"profile"`
	Host       string `json:"host"`
	Port       int    `json:"port"`
	Proto      string `json:"proto"`
	Username   string `json:"username"`
	Password   string `json:"password"`
	ClientCert bool   `json:"clientCert"`
	Wrapped    bool   `json:"wrapped"`
}

type Client struct {
	config  Config
	protect func(int) bool
	event   func(string)

	stopped            atomic.Bool
	mu                 sync.Mutex
	started, connected bool
	tun                *tunnel
	err                error
	// Each transition wakes all concurrent TCP and DNS waiters.
	changed chan struct{}
}

func New(config Config, protect func(int) bool, event func(string)) (*Client, error) {
	addr, err := netip.ParseAddr(config.Host)
	if err != nil || addr.Zone() != "" || addr.IsUnspecified() || addr.IsMulticast() ||
		config.Port < 1 || config.Port > 65535 ||
		(config.Proto != "tcp" && config.Proto != "udp") ||
		(config.Wrapped && (!addr.IsLoopback() || config.Proto != "tcp")) ||
		(!config.Wrapped && protect == nil) ||
		len(config.Profile) == 0 || len(config.Profile) > 1<<20 || strings.Contains(config.Profile, "\x00") ||
		strings.ContainsAny(config.Username, "\x00\r\n") || strings.ContainsAny(config.Password, "\x00\r\n") {
		return nil, errors.New("OpenVPN: CONFIG_ERROR")
	}
	return &Client{config: config, protect: protect, event: event, changed: make(chan struct{})}, nil
}

// An assigned IP alone is insufficient. OpenVPN must also report CONNECTED
// after authenticating the peer and configuring the data channel.
func (c *Client) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if network != "tcp" && network != "udp" && network != "tcp4" && network != "tcp6" &&
		network != "udp4" && network != "udp6" {
		return nil, errors.New("OpenVPN: unsupported network")
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		c.mu.Lock()
		if c.err != nil {
			err := c.err
			c.mu.Unlock()
			return nil, err
		}
		if !c.started {
			c.started = true
			go c.run()
		}
		if c.connected && c.tun != nil {
			t := c.tun
			t.wg.Add(1)
			c.mu.Unlock()
			defer t.wg.Done()
			stop := context.AfterFunc(t.ctx, cancel)
			defer stop()
			conn, err := t.dial(ctx, network, address)
			if err != nil {
				return nil, err
			}
			if ctx.Err() != nil || t.ctx.Err() != nil {
				conn.Close()
				return nil, net.ErrClosed
			}
			return conn, nil
		}
		changed := c.changed
		c.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-changed:
		}
	}
}

func (c *Client) notifyLocked() {
	close(c.changed)
	c.changed = make(chan struct{})
}

// A route or address change gets a new stack; never reuse an old IP session.
func (c *Client) attach(t *tunnel) bool {
	c.mu.Lock()
	if c.err != nil {
		c.mu.Unlock()
		t.close()
		return false
	}
	old := c.tun
	c.tun = t
	c.connected = false
	c.mu.Unlock()
	if old != nil {
		old.close()
	}
	return true
}

func (c *Client) transition(code string) {
	c.mu.Lock()
	if c.err != nil {
		c.mu.Unlock()
		return
	}
	var release *tunnel
	if code == "CONNECTED" && c.tun == nil {
		code = "TUN_FAILED"
	}
	c.connected = code == "CONNECTED"
	if !c.connected {
		release, c.tun = c.tun, nil
		if code != "RECONNECTING" {
			c.stopped.Store(true)
			if code == "" {
				c.err = net.ErrClosed
			} else {
				c.err = errors.New("OpenVPN: " + code)
			}
		}
	}
	c.notifyLocked()
	c.mu.Unlock()
	if release != nil {
		release.close()
	}
	if code != "" && c.event != nil {
		c.event(code)
	}
}

func (c *Client) Close() error {
	c.transition("")
	return nil
}
