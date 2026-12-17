package main

import (
	"context"
	"testing"

	"github.com/xtls/xray-core/common/session"
)

func TestOpenVPNVerifierFailure(t *testing.T) {
	for _, tt := range []struct {
		tag            string
		rejected, want bool
	}{
		{"verifier-in", true, true},
		{"verifier-in", false, false},
		{"tun-in", true, false},
		{"", true, false},
	} {
		ctx := context.Background()
		if tt.tag != "" {
			ctx = session.ContextWithInbound(ctx, &session.Inbound{Tag: tt.tag})
		}
		notified := false
		reportVerifierRejection(ctx, tt.rejected, func() { notified = true })
		if notified != tt.want {
			t.Fatalf("tag=%q rejected=%v notification=%v", tt.tag, tt.rejected, notified)
		}
		reportVerifierRejection(ctx, tt.rejected, nil)
	}
}
