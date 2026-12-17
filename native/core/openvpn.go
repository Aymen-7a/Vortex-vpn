package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/common/task"
	"github.com/xtls/xray-core/core"
	loader "github.com/xtls/xray-core/infra/conf/serial"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"vortexcore/openvpn"
)

// Keep the profile inside the private core process. Xray's JSON registry is
// closed, but the outbound factory accepts a registered protobuf message.
func init() {
	common.Must(common.RegisterConfig((*wrapperspb.BytesValue)(nil), func(_ context.Context, data interface{}) (interface{}, error) {
		var config openvpn.Config
		if err := json.Unmarshal(data.(*wrapperspb.BytesValue).Value, &config); err != nil {
			return nil, errors.New("invalid OpenVPN settings")
		}
		client, err := openvpn.New(config, protectFd)
		if err != nil {
			return nil, err
		}
		return &openVPNOutbound{Client: client}, nil
	}))
}

func loadVortexConfig(r io.Reader) (*core.Config, error) {
	config, err := loader.DecodeJSONConfig(r)
	if err != nil {
		return nil, err
	}
	profiles := make(map[int][]byte)
	for i := range config.OutboundConfigs {
		ob := &config.OutboundConfigs[i]
		if !strings.EqualFold(ob.Protocol, "openvpn") {
			continue
		}
		if ob.Settings == nil {
			return nil, errors.New("missing OpenVPN profile")
		}
		profiles[i] = *ob.Settings
		// Build the ordinary routing, tags and sender settings. Keep the
		// placeholder fail-closed until the typed handler is installed.
		ob.Protocol, ob.Settings = "blackhole", nil
	}
	built, err := config.Build()
	if err != nil {
		return nil, err
	}
	for i, raw := range profiles {
		if i >= len(built.Outbound) || built.Outbound[i].Tag != config.OutboundConfigs[i].Tag {
			return nil, errors.New("OpenVPN outbound routing mismatch")
		}
		built.Outbound[i].ProxySettings = serial.ToTypedMessage(wrapperspb.Bytes(raw))
	}
	return built, nil
}

type openVPNOutbound struct{ *openvpn.Client }

// Installed once by the Android IPC owner, before the core starts.
var reportOpenVPNVerifierFailure func(openvpn.SessionFailure)

func openVPNVerifierFailureLine(stage openvpn.SessionFailure) string {
	switch stage {
	case openvpn.FailureInvalidProfile:
		return "openvpn_profile_invalid\n"
	case openvpn.FailureLocalCredentials:
		return "openvpn_local_credentials\n"
	case openvpn.FailureAuthenticationRejected:
		return "openvpn_auth_failed\n"
	case openvpn.FailureTLSVerification:
		return "openvpn_tls_verify_failed\n"
	case openvpn.FailureEndpointDNS:
		return "openvpn_endpoint_dns_failed\n"
	case openvpn.FailureConnectTimeout:
		return "openvpn_connect_timeout\n"
	default:
		return ""
	}
}

func openVPNVerifierIPCReporter(w io.Writer, lock *sync.Mutex) func(openvpn.SessionFailure) {
	return func(stage openvpn.SessionFailure) {
		line := openVPNVerifierFailureLine(stage)
		if line == "" {
			return
		}
		lock.Lock()
		defer lock.Unlock()
		_, _ = io.WriteString(w, line)
	}
}

func reportVerifierFailure(ctx context.Context, err error, report func(openvpn.SessionFailure)) {
	if report == nil {
		return
	}
	in := session.InboundFromContext(ctx)
	if in == nil || in.Tag != "verifier-in" {
		return
	}
	var stage openvpn.SessionFailure
	if errors.As(err, &stage) && openVPNVerifierFailureLine(stage) != "" {
		report(stage)
	}
}

func (h *openVPNOutbound) Process(ctx context.Context, link *transport.Link, _ internet.Dialer) error {
	outbounds := session.OutboundsFromContext(ctx)
	if len(outbounds) == 0 {
		return errors.New("missing VPN target")
	}
	ob := outbounds[len(outbounds)-1]
	if !ob.Target.IsValid() {
		return errors.New("invalid VPN target")
	}
	ob.Name, ob.CanSpliceCopy = "openvpn", 3
	target := ob.Target
	network := "tcp"
	idle := 24 * time.Hour
	if target.Network == xnet.Network_UDP {
		network, idle = "udp", 3*time.Minute
	} else if target.Network != xnet.Network_TCP {
		return errors.New("invalid VPN transport")
	}

	dialCtx, stop := context.WithTimeout(ctx, 30*time.Second)
	conn, err := h.Dial(dialCtx, network, target.Address.String(), target.Port.Value())
	stop()
	if err != nil {
		reportVerifierFailure(ctx, err, reportOpenVPNVerifierFailure)
		return err
	}
	defer conn.Close()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	timer := signal.CancelAfterInactivity(ctx, cancel, idle)
	defer timer.SetTimeout(0)
	reader := buf.NewReader(conn)
	if network == "udp" {
		reader = buf.NewPacketReader(conn)
	}
	request := func() error {
		defer timer.SetTimeout(2 * time.Minute)
		err := buf.Copy(link.Reader, buf.NewWriter(conn), buf.UpdateActivity(timer))
		if tcp, ok := conn.(interface{ CloseWrite() error }); ok && err == nil {
			_ = tcp.CloseWrite()
		}
		return err
	}
	response := func() error {
		defer timer.SetTimeout(2 * time.Minute)
		return buf.Copy(reader, link.Writer, buf.UpdateActivity(timer))
	}
	return task.Run(ctx, request, task.OnSuccess(response, task.Close(link.Writer)))
}
