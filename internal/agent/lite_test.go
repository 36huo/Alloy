package agent

import (
	"context"
	"testing"
	"time"

	"alloy/internal/model"
	"alloy/internal/xrayapi"
)

func TestLiteSyncUsersOnlyVLESSInbound(t *testing.T) {
	cfg := DefaultLiteConfig()
	cfg.StateDir = t.TempDir()
	cfg.APIToken = "token-123456"
	cfg.ClusterSecret = "secret-123456"
	cfg.NodeID = 7
	cfg.VlessInboundTag = "vless-ws"
	cfg.VlessFlow = ""
	mock := xrayapi.NewMock(false)
	a, err := NewWithBackend(cfg, mock)
	if err != nil {
		t.Fatal(err)
	}
	desired := []model.DesiredUser{{
		UserID: 1, Username: "u1", RealityEmail: model.RealityEmail(1), UUID: "uuid-1", Flow: cfg.VlessFlow,
		SSEmail: model.SSEmail(1), SSKey: "ss-key",
	}}
	ctx := context.Background()
	if _, ok, msg := a.syncUsers(ctx, desired); !ok {
		t.Fatalf("syncUsers failed: %s", msg)
	}
	spec, found := mock.GetUserSpec(ctx, "vless-ws", model.RealityEmail(1))
	if !found || spec.UUID != "uuid-1" || spec.Flow != "" || spec.Protocol != xrayapi.ProtoVLESS {
		t.Fatalf("unexpected lite vless spec: found=%v spec=%+v", found, spec)
	}
	if _, found := mock.GetUserSpec(ctx, model.SSInboundTag, model.SSEmail(1)); found {
		t.Fatal("lite agent must not manage Shadowsocks inbound")
	}
	// Credential rotation must update the existing email in place.
	desired[0].UUID = "uuid-2"
	if _, ok, msg := a.syncUsers(ctx, desired); !ok {
		t.Fatalf("syncUsers rotate failed: %s", msg)
	}
	spec, found = mock.GetUserSpec(ctx, "vless-ws", model.RealityEmail(1))
	if !found || spec.UUID != "uuid-2" {
		t.Fatalf("rotated UUID not applied: found=%v spec=%+v", found, spec)
	}
}

func TestComputeDesiredNodeDisabledOrRemoved(t *testing.T) {
	cfg := DefaultConfig()
	cfg.StateDir = t.TempDir()
	cfg.APIToken = "token-123456"
	cfg.ClusterSecret = "secret-123456"
	cfg.NodeID = 1
	a, err := NewWithBackend(cfg, xrayapi.NewMock(false))
	if err != nil {
		t.Fatal(err)
	}
	user := model.ConfigUser{ID: 1, Username: "u1", UUID: "uuid-1", SSKey: "ss-key", Enabled: true}
	mk := func(nodes []model.ConfigNode) *model.ConfigPayload {
		return &model.ConfigPayload{
			Settings: model.ConfigSettings{DefaultResetDay: 1, Timezone: "UTC"},
			Users:    []model.ConfigUser{user},
			Nodes:    nodes,
		}
	}
	if got := a.computeDesired(mk([]model.ConfigNode{{ID: 1, Policy: model.NodePolicy{Disabled: true}}}), false, time.Now()); len(got) != 0 {
		t.Fatalf("disabled node should have no desired users, got %d", len(got))
	}
	if got := a.computeDesired(mk([]model.ConfigNode{{ID: 2}}), false, time.Now()); len(got) != 0 {
		t.Fatalf("node removed from config should have no desired users, got %d", len(got))
	}
	if got := a.computeDesired(mk([]model.ConfigNode{{ID: 1}}), false, time.Now()); len(got) != 1 {
		t.Fatalf("enabled node should have 1 desired user, got %d", len(got))
	}
}
