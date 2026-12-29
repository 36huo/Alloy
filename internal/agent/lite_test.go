package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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

func TestSyncRejectsForeignOriginAndSignsResponse(t *testing.T) {
	cfg := DefaultLiteConfig()
	cfg.StateDir = t.TempDir()
	cfg.APIToken = "token-123456"
	cfg.NodeID = 1
	a, err := NewWithBackend(cfg, xrayapi.NewMock(false))
	if err != nil {
		t.Fatal(err)
	}
	peerPub, peerPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	a.cfgPayload = &model.ConfigPayload{
		Version: 1,
		Nodes: []model.ConfigNode{
			{ID: 1},
			{ID: 2, SyncPublicKey: model.EncodePublicKey(peerPub)},
		},
	}
	a.mu.Unlock()
	mkReq := func(originID int64) *http.Request {
		body, _ := json.Marshal(model.SyncRequest{
			NodeID: 2,
			Ledger: []model.CounterEntry{{
				OriginID: originID, Epoch: "e1", UserID: 1, Cycle: time.Now().UTC().Format("20060102"), Protocol: "reality", Uplink: 10, Downlink: 20,
			}},
		})
		sig, err := model.SignSyncRequest(peerPriv, 2, body)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "/v1/sync", bytes.NewReader(body))
		req.Header.Set("X-Alloy-Sync-Signature", sig)
		return req
	}
	// Entry claiming another origin (1) from sender 2 must be rejected.
	rec := httptest.NewRecorder()
	a.handleSync(rec, mkReq(1))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("foreign origin entry should be rejected, got %d body=%s", rec.Code, rec.Body.String())
	}
	// Own-origin entry succeeds and response is signed by this node.
	rec = httptest.NewRecorder()
	a.handleSync(rec, mkReq(2))
	if rec.Code != http.StatusOK {
		t.Fatalf("own origin sync failed: %d body=%s", rec.Code, rec.Body.String())
	}
	ownPub, err := model.DecodePublicKey(a.SyncPublicKeyB64())
	if err != nil {
		t.Fatal(err)
	}
	if err := model.VerifySyncResponse(ownPub, 1, rec.Body.Bytes(), rec.Header().Get("X-Alloy-Sync-Signature")); err != nil {
		t.Fatalf("sync response signature invalid: %v", err)
	}
	var resp model.SyncResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.NodeID != 1 {
		t.Fatalf("unexpected response node id %d", resp.NodeID)
	}
	for _, e := range resp.Ledger {
		if e.OriginID != 1 {
			t.Fatalf("response leaked foreign origin entry: %+v", e)
		}
	}
}
