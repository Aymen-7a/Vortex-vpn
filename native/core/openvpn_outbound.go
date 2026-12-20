package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"

	"vortexcore/openvpn"
	"vortexcore/ovpnwire"
)

// Xray's JSON protocol registry is private. Let it build all handlers and
// routing metadata, using a closed placeholder for each OpenVPN outbound.
// Install our registered, typed proxy before the instance can be started.
func loadVortexConfig(r io.Reader) (*core.Config, error) {
	raw, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	if !bytes.Contains(raw, []byte(`"openvpn"`)) {
		return core.LoadConfig("json", bytes.NewReader(raw))
	}
	var top map[string]json.RawMessage
	var entries []json.RawMessage
	invalid := errors.New("invalid OpenVPN outbound")
	if json.Unmarshal(raw, &top) != nil || json.Unmarshal(top["outbounds"], &entries) != nil {
		return nil, invalid
	}
	type spec struct {
		Tag      string
		Protocol string
		Settings json.RawMessage
	}
	selected := make(map[int]spec)
	for i, data := range entries {
		var ob spec
		if json.Unmarshal(data, &ob) != nil {
			return nil, invalid
		}
		if ob.Protocol != "openvpn" {
			continue
		}
		if len(ob.Settings) == 0 || ob.Tag == "" {
			return nil, invalid
		}
		selected[i] = ob
		entries[i], err = json.Marshal(map[string]string{"protocol": "blackhole", "tag": ob.Tag})
		if err != nil {
			return nil, err
		}
	}
	top["outbounds"], err = json.Marshal(entries)
	if err != nil {
		return nil, err
	}
	data, err := json.Marshal(top)
	if err != nil {
		return nil, err
	}
	cfg, err := core.LoadConfig("json", bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	for i, ob := range selected {
		if i >= len(cfg.Outbound) || cfg.Outbound[i].Tag != ob.Tag {
			return nil, invalid
		}
		cfg.Outbound[i].ProxySettings = serial.ToTypedMessage(&ovpnwire.Config{Slot: uint32(i), Settings: ob.Settings})
	}
	return cfg, nil
}

func init() {
	common.Must(common.RegisterConfig((*ovpnwire.Config)(nil), func(_ context.Context, data any) (any, error) {
		wire := data.(*ovpnwire.Config)
		var profile openvpn.Config
		if json.Unmarshal(wire.Settings, &profile) != nil {
			return nil, errors.New("invalid OpenVPN configuration")
		}
		client, err := openvpn.New(profile, func(fd int) bool { return protectFd(uintptr(fd)) },
			func(code string) { sendOpenVpnEvent(wire.Slot, code) })
		if err != nil {
			return nil, err
		}
		return &vpnOutbound{client}, nil
	}))
}

type vpnDialer interface {
	DialContext(context.Context, string, string) (net.Conn, error)
	Close() error
}

type vpnOutbound struct{ vpnDialer }

func (h *vpnOutbound) Process(ctx context.Context, link *transport.Link, _ internet.Dialer) error {
	chain := session.OutboundsFromContext(ctx)
	if len(chain) == 0 || !chain[len(chain)-1].Target.IsValid() {
		return errors.New("missing OpenVPN destination")
	}
	ob := chain[len(chain)-1]
	ob.Name = "openvpn"
	dest := ob.Target
	if dest.Network == xnet.Network_UDP {
		return h.datagrams(ctx, link, dest)
	}
	if dest.Network != xnet.Network_TCP {
		return errors.New("unsupported OpenVPN stream")
	}
	conn, err := h.DialContext(ctx, "tcp", dest.NetAddr())
	if err != nil {
		return err
	}
	defer conn.Close()
	// A full Xray pipe can block even after the virtual socket closes.
	stop := context.AfterFunc(ctx, func() {
		conn.Close()
		common.Interrupt(link.Reader)
		common.Interrupt(link.Writer)
	})
	defer stop()
	// Half-close only the send side on uplink EOF. The peer may still reply.
	uplink := make(chan error, 1)
	go func() {
		e := buf.Copy(link.Reader, buf.NewWriter(conn))
		if closer, ok := conn.(interface{ CloseWrite() error }); ok && e == nil {
			e = closer.CloseWrite()
		}
		uplink <- e
		if e != nil {
			conn.Close()
		}
	}()
	err = buf.Copy(buf.NewReader(conn), link.Writer)
	// The Xray handler interrupts link.Reader when Process returns.
	select {
	case e := <-uplink:
		if e != nil {
			return e
		}
	default:
	}
	return err
}

// Each UDP packet may have its own destination. Use only connected sockets
// from the VPN's virtual stack; never net.Dial or a device resolver.
func (h *vpnOutbound) datagrams(ctx context.Context, link *transport.Link, dest xnet.Destination) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	flows := make(map[string]net.Conn)
	var writers sync.WaitGroup
	var writeMu sync.Mutex
	idle := time.AfterFunc(2*time.Minute, cancel)
	defer idle.Stop()
	interrupt := context.AfterFunc(ctx, func() {
		common.Interrupt(link.Reader)
		common.Interrupt(link.Writer)
	})
	defer interrupt()
	defer func() {
		// Stop blocked downlink writes before joining the per-destination readers.
		// A normal EOF preserves anything already buffered for the application.
		if ctx.Err() == nil {
			interrupt()
			common.Close(link.Writer)
		}
		for _, c := range flows {
			c.Close()
		}
		writers.Wait()
	}()
	for {
		mb, err := link.Reader.ReadMultiBuffer()
		for len(mb) > 0 {
			rest, b := buf.SplitFirst(mb)
			mb = rest
			target := dest
			if b.UDP != nil {
				target = *b.UDP
			}
			key := target.NetAddr()
			c := flows[key]
			if c == nil {
				if len(flows) >= 32 || target.Network != xnet.Network_UDP || !target.IsValid() {
					b.Release()
					buf.ReleaseMulti(mb)
					return errors.New("invalid OpenVPN UDP flow")
				}
				var e error
				c, e = h.DialContext(ctx, "udp", key)
				if e != nil {
					b.Release()
					buf.ReleaseMulti(mb)
					return e
				}
				flows[key] = c
				writers.Go(func() {
					for {
						reply := buf.NewWithSize(65536)
						n, e := c.Read(reply.Extend(65536))
						if e != nil {
							reply.Release()
							cancel()
							return
						}
						reply.Resize(0, int32(n))
						reply.UDP = &target
						idle.Reset(2 * time.Minute)
						writeMu.Lock()
						e = link.Writer.WriteMultiBuffer(buf.MultiBuffer{reply})
						writeMu.Unlock()
						if e != nil {
							cancel()
							return
						}
					}
				})
			}
			idle.Reset(2 * time.Minute)
			_, e := c.Write(b.Bytes())
			b.Release()
			if e != nil {
				buf.ReleaseMulti(mb)
				return e
			}
		}
		if err != nil || ctx.Err() != nil {
			return err
		}
	}
}
