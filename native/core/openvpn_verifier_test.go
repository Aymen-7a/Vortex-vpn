package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/xtls/xray-core/common/session"
	"vortexcore/openvpn"
)

func TestOpenVPNVerifierFailure(t *testing.T) {
	for _, tt := range []struct {
		label string
		tag   string
		err   error
		want  string
	}{
		{"profile", "verifier-in", openvpn.FailureInvalidProfile, "openvpn_profile_invalid\n"},
		{"local-credentials", "verifier-in", openvpn.FailureLocalCredentials, "openvpn_local_credentials\n"},
		{"peer-auth", "verifier-in", openvpn.FailureAuthenticationRejected, "openvpn_auth_failed\n"},
		{"cert", "verifier-in", openvpn.FailureTLSVerification, "openvpn_tls_verify_failed\n"},
		{"dns", "verifier-in", openvpn.FailureEndpointDNS, "openvpn_endpoint_dns_failed\n"},
		{"timeout", "verifier-in", openvpn.FailureConnectTimeout, "openvpn_connect_timeout\n"},
		{"wrapped-typed", "verifier-in", fmt.Errorf("ignore this detail: %w", openvpn.FailureTLSVerification), "openvpn_tls_verify_failed\n"},
		{"unknown-native", "verifier-in", openvpn.FailureNativeSession, ""},
		{"unrecognized-value", "verifier-in", openvpn.SessionFailure(99), ""},
		{"text-is-not-evidence", "verifier-in", errors.New("openvpn_auth_failed"), ""},
		{"context-timeout-is-not-a-native-stage", "verifier-in", context.DeadlineExceeded, ""},
		{"other-inbound", "tun-in", openvpn.FailureAuthenticationRejected, ""},
		{"similar-tag", "verifier-in-shadow", openvpn.FailureTLSVerification, ""},
		{"missing-inbound", "", openvpn.FailureAuthenticationRejected, ""},
		{"no-error", "verifier-in", nil, ""},
	} {
		t.Run(tt.label, func(t *testing.T) {
			ctx := context.Background()
			if tt.tag != "" {
				ctx = session.ContextWithInbound(ctx, &session.Inbound{Tag: tt.tag})
			}
			var wire bytes.Buffer
			reportVerifierFailure(ctx, tt.err, openVPNVerifierIPCReporter(&wire, &sync.Mutex{}))
			if got := wire.String(); got != tt.want {
				t.Fatalf("got %q, want %q", got, tt.want)
			}
			reportVerifierFailure(ctx, tt.err, nil)
		})
	}
}
