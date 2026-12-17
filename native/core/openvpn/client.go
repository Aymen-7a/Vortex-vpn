package openvpn

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"sync/atomic"
)

// Config is delivered over the same private stdin pipe as Xray's configuration.
type Config struct {
	Host       string
	Port       uint16
	Proto      string
	Profile    string
	Username   string
	Password   string
	ClientCert bool
}

// Client owns one authenticated session. Concurrent Xray flows wait on the same
// state change, including during OpenVPN's own ping-restart/reconnect cycle.
type Client struct {
	authRejected atomic.Bool

	config    Config
	protect   func(uintptr) bool
	ctx       context.Context
	cancel    context.CancelFunc
	start     sync.Once
	mu        sync.Mutex
	network   *tunnelNet
	connected bool
	changed   chan struct{}
}

// AuthenticationRejected is set only by a fatal OpenVPN AUTH_FAILED event.
// A socket error, invalid profile or failed connectivity check is not a rejection.
func (c *Client) AuthenticationRejected() bool { return c.authRejected.Load() }

func New(config Config, protect func(uintptr) bool) (*Client, error) {
	if config.Port == 0 || config.Host == "" || config.Profile == "" ||
		(config.Proto != "tcp" && config.Proto != "udp") || protect == nil ||
		strings.ContainsAny(config.Host, "\x00\r\n ") || strings.ContainsRune(config.Profile, 0) ||
		strings.ContainsRune(config.Username, 0) || strings.ContainsRune(config.Password, 0) {
		return nil, errors.New("invalid OpenVPN configuration")
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Client{config: config, protect: protect, ctx: ctx, cancel: cancel, changed: make(chan struct{})}, nil
}

func (c *Client) run() {
	defer c.Close()
	// Resolve only the VPN endpoint on the underlying network, before the
	// OpenVPN client starts. All user destinations use tunnelNet.resolve.
	cfg := c.config
	ips, err := net.DefaultResolver.LookupNetIP(c.ctx, "ip", cfg.Host)
	if err != nil || len(ips) == 0 || c.ctx.Err() != nil {
		return
	}
	// Keep the resolver's ordering. Pass only numeric addresses from this
	// endpoint as connection targets, independently of the original host
	// and of any server identity restrictions in the unmodified profile.
	endpoints := make([]string, 0, len(ips))
	seen := make(map[string]bool)
	for _, ip := range ips {
		host := ip.Unmap().String()
		if !seen[host] {
			seen[host] = true
			endpoints = append(endpoints, host)
		}
	}
	runNative(c, strings.Join(endpoints, " "))
}

func (c *Client) setConnected(ready bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.connected = ready && c.network != nil && c.ctx.Err() == nil
	close(c.changed)
	c.changed = make(chan struct{})
}

func (c *Client) setNetwork(n *tunnelNet) bool {
	c.mu.Lock()
	if n != nil && c.ctx.Err() != nil {
		c.mu.Unlock()
		n.close()
		return false
	}
	old := c.network
	c.network = n
	c.connected = false // TUN creation alone does not prove authentication.
	c.mu.Unlock()
	if old != nil {
		old.close()
	}
	return true
}

func (c *Client) wait(ctx context.Context) (*tunnelNet, error) {
	c.start.Do(func() { go c.run() })
	for {
		c.mu.Lock()
		n, ready, changed := c.network, c.connected, c.changed
		c.mu.Unlock()
		if c.ctx.Err() != nil {
			return nil, errors.New("OpenVPN session unavailable")
		}
		if ready && n != nil {
			return n, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-c.ctx.Done():
			return nil, errors.New("OpenVPN session closed")
		case <-changed:
		}
	}
}

func (c *Client) Dial(ctx context.Context, network, host string, port uint16) (net.Conn, error) {
	n, err := c.wait(ctx)
	if err != nil {
		return nil, err
	}
	ip, err := n.resolve(ctx, host)
	if err != nil {
		return nil, err
	}
	return n.dialIP(ctx, network, ip, port)
}

func (c *Client) Close() error {
	c.cancel()
	c.setNetwork(nil)
	return nil
}
