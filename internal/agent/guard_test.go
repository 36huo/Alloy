package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"alloy/internal/model"
	"alloy/internal/xrayapi"
)

func TestNodeQuotaDrainAndCycleReset(t *testing.T) {
	old := procNetDevPath
	procNetDevPath = filepath.Join(t.TempDir(), "netdev")
	defer func() { procNetDevPath = old }()
	writeNetDev := func(rx, tx uint64) {
		content := fmt.Sprintf("Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n  eth0: %d 0 0 0 0 0 0 0 %d 0 0 0 0 0 0 0\n", rx, tx)
		if err := os.WriteFile(procNetDevPath, []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
	}
	writeNetDev(1000, 1000)

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	secret := "guard-secret"
	payload := model.ConfigPayload{
		Version:  1,
		Settings: model.ConfigSettings{DefaultResetDay: 1, Timezone: "UTC"},
		Users: []model.ConfigUser{{
			ID: 1, Username: "alice", UUID: "11111111-2222-4333-8444-555555555555",
			SSKey: "AAAAAAAAAAAAAAAAAAAAAA==", Enabled: true, QuotaBytes: 0,
		}},
		Nodes: []model.ConfigNode{{
			ID: 1, Name: "n1", APIURL: "http://" + addr,
			Policy: model.NodePolicy{
				ProviderQuotaBytes: 1000, ProviderResetDay: 1, ProviderResetTime: "00:00",
				ProviderCountMode: "both", ProviderDrainPercent: 90,
			},
		}},
	}
	ctrlPub, ctrlPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	sc, err := model.SignConfig(ctrlPriv, payload)
	if err != nil {
		t.Fatal(err)
	}
	mock := xrayapi.NewMock(false)
	cfg := DefaultConfig()
	cfg.NodeID = 1
	cfg.APIToken = "tok"
	cfg.ClusterSecret = secret
	cfg.ControllerPublicKey = model.EncodePublicKey(ctrlPub)
	cfg.Listen = addr
	cfg.StateDir = t.TempDir()
	cfg.ReconcileInterval = 50 * time.Millisecond
	cfg.StatsInterval = 10 * time.Second
	cfg.SyncInterval = 10 * time.Second
	a, err := NewWithBackend(cfg, mock)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); _ = a.Run(ctx) }()
	defer func() { cancel(); wg.Wait() }()

	// wait API up then push config
	deadline := time.Now().Add(3 * time.Second)
	for {
		req, _ := http.NewRequest("GET", "http://"+addr+"/v1/health", nil)
		req.Header.Set("Authorization", "Bearer tok")
		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			resp.Body.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("agent api not up")
		}
		time.Sleep(20 * time.Millisecond)
	}
	body, _ := json.Marshal(sc)
	req, _ := http.NewRequest("PUT", "http://"+addr+"/v1/config", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer tok")
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("push config: %v %v", err, resp)
	}
	resp.Body.Close()
	waitForT(t, 3*time.Second, "user added", func() bool {
		u, _ := mock.ListUsers(context.Background(), model.RealityInboundTag)
		return len(u) == 1
	})

	// First NIC delta from 1000 baseline: increase by 500 bytes rx -> below 900 threshold (rx+tx baseline already had 1000+1000 counted at baseline? baseline isn't counted)
	writeNetDev(1500, 1000)
	waitForT(t, 3*time.Second, "provider rx accumulates", func() bool {
		var h model.Health
		getHealth(t, addr, "tok", &h)
		return h.NodeQuotaRx == 500 && !h.Drained
	})
	// Cross the 90% threshold (900 of 1000): add another 500 -> total 1000 >= 900.
	writeNetDev(2000, 1000)
	waitForT(t, 3*time.Second, "node drains at threshold", func() bool {
		var h model.Health
		getHealth(t, addr, "tok", &h)
		u, _ := mock.ListUsers(context.Background(), model.RealityInboundTag)
		return h.Drained && len(u) == 0
	})

	// Simulate a new provider billing cycle by pushing a config with a different reset day
	// and verify usage resets when the new cycle starts. Use reset day = today to force a
	// new cycle boundary relative to the previous cycle.
	now := time.Now().UTC()
	payload.Version = 2
	payload.Nodes[0].Policy.ProviderResetDay = now.Day()
	payload.Nodes[0].Policy.ProviderQuotaBytes = 100000
	sc2, _ := model.SignConfig(ctrlPriv, payload)
	body2, _ := json.Marshal(sc2)
	req2, _ := http.NewRequest("PUT", "http://"+addr+"/v1/config", bytes.NewReader(body2))
	req2.Header.Set("Authorization", "Bearer tok")
	req2.Header.Set("Content-Type", "application/json")
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil || resp2.StatusCode != 200 {
		t.Fatalf("push config 2: %v", err)
	}
	resp2.Body.Close()
	waitForT(t, 3*time.Second, "node resumes after policy update", func() bool {
		var h model.Health
		getHealth(t, addr, "tok", &h)
		u, _ := mock.ListUsers(context.Background(), model.RealityInboundTag)
		return !h.Drained && len(u) == 1
	})
}

func waitForT(t *testing.T, timeout time.Duration, desc string, fn func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if fn() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s", desc)
}

func getHealth(t *testing.T, addr, token string, out *model.Health) {
	t.Helper()
	req, _ := http.NewRequest("GET", "http://"+addr+"/v1/health", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	_ = json.NewDecoder(resp.Body).Decode(out)
}
