package agent

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"alloy/internal/model"
	"alloy/internal/xrayapi"
)

func TestWaitModeAuthAndBootstrapPinning(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	cfg := DefaultConfig()
	cfg.NodeID = 0
	cfg.APIToken = "local-generated-token"
	cfg.ClusterSecret = "wait-secret"
	cfg.Listen = addr
	cfg.StateDir = t.TempDir()
	cfg.ReconcileInterval = 100 * time.Millisecond
	cfg.StatsInterval = time.Hour
	cfg.SyncInterval = time.Hour
	cfg.Mock = true
	a, err := NewWithBackend(cfg, xrayapi.NewMock(false))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); _ = a.Run(ctx) }()
	defer func() { cancel(); wg.Wait() }()

	waitForT(t, 3*time.Second, "agent api up", func() bool {
		c, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			c.Close()
			return true
		}
		return false
	})
	pub, _, _ := ed25519.GenerateKey(nil)
	otherPub, _, _ := ed25519.GenerateKey(nil)
	doReq := func(headers map[string]string) (int, model.Health) {
		req, _ := http.NewRequest("GET", "http://"+addr+"/v1/health", nil)
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return 0, model.Health{}
		}
		defer resp.Body.Close()
		var h model.Health
		if resp.StatusCode == 200 {
			_ = json.NewDecoder(resp.Body).Decode(&h)
		}
		return resp.StatusCode, h
	}
	base := map[string]string{"Authorization": "Bearer local-generated-token"}
	// Cluster secret must no longer authenticate node API.
	if code, _ := doReq(map[string]string{"X-Alloy-Cluster-Secret": "wait-secret", "X-Alloy-Node-ID": "7"}); code != 401 {
		t.Fatalf("cluster secret should not auth node API, got %d", code)
	}
	if code, _ := doReq(map[string]string{"Authorization": "Bearer wrong", "X-Alloy-Node-ID": "7"}); code != 401 {
		t.Fatalf("wrong token should be 401, got %d", code)
	}
	if code, _ := doReq(base); code != 401 {
		t.Fatalf("missing controller public key should be 401, got %d", code)
	}
	withKey := map[string]string{
		"Authorization":                 "Bearer local-generated-token",
		"X-Alloy-Node-ID":               "7",
		"X-Alloy-Controller-Public-Key": model.EncodePublicKey(pub),
	}
	code, h := doReq(withKey)
	if code != 200 || h.NodeID != 7 {
		t.Fatalf("wait mode bootstrap failed: code=%d node_id=%d", code, h.NodeID)
	}
	// Pinned key mismatch must be rejected.
	badKey := map[string]string{
		"Authorization":                 "Bearer local-generated-token",
		"X-Alloy-Node-ID":               "7",
		"X-Alloy-Controller-Public-Key": model.EncodePublicKey(otherPub),
	}
	if code, _ := doReq(badKey); code != 401 {
		t.Fatalf("controller public key mismatch should be 401, got %d", code)
	}
	// Node ID is immutable after binding.
	otherID := map[string]string{
		"Authorization":                 "Bearer local-generated-token",
		"X-Alloy-Node-ID":               "8",
		"X-Alloy-Controller-Public-Key": model.EncodePublicKey(pub),
	}
	if code, _ := doReq(otherID); code != 401 {
		t.Fatalf("mismatched node id should be 401, got %d", code)
	}
}
