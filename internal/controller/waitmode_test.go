package controller_test

import (
	"context"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"alloy/internal/agent"
	"alloy/internal/controller"
	"alloy/internal/model"
	"alloy/internal/store"
	"alloy/internal/xrayapi"
)

func TestWaitModeControllerAssignsNodeIDAndToken(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	hash, _ := controller.HashPasswordForInit("testpass")
	_ = st.CreateAdmin("admin", hash)
	srv := controller.NewServer(st, "test")
	srv.SetPollInterval(40 * time.Millisecond)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	api := newAPIClient(t, ts.URL)
	if code := api.do("POST", "/api/login", map[string]string{"username": "admin", "password": "testpass"}, nil); code != 200 {
		t.Fatalf("login: %d", code)
	}
	agentPort := freePort(t)
	agentURL := "http://127.0.0.1:" + itoa(int64(agentPort))
	var nodeResp struct {
		Node model.Node `json:"node"`
	}
	if code := api.do("POST", "/api/nodes", map[string]any{
		"name": "wait-node", "public_host": "203.0.113.60",
		"reality_sni": "www.microsoft.com", "shadowtls_sni": "www.cloudflare.com",
		"api_url": agentURL, "api_token": "node-local-generated-token",
	}, &nodeResp); code != 200 {
		t.Fatalf("create node: %d", code)
	}
	var userResp struct {
		User model.UserView `json:"user"`
	}
	if code := api.do("POST", "/api/users", map[string]any{"username": "alice", "enabled": true, "quota_bytes": 0}, &userResp); code != 200 {
		t.Fatalf("create user: %d", code)
	}
	secret, _ := st.ClusterSecret()
	mock := xrayapi.NewMock(false)
	cfg := agent.DefaultConfig()
	cfg.NodeID = 0
	cfg.APIToken = "node-local-generated-token"
	cfg.ClusterSecret = secret
	cfg.Listen = "127.0.0.1:" + itoa(int64(agentPort))
	cfg.StateDir = t.TempDir()
	cfg.StatsInterval = time.Hour
	cfg.SyncInterval = time.Hour
	cfg.ReconcileInterval = 50 * time.Millisecond
	cfg.Version = "test"
	ag, err := agent.NewWithBackend(cfg, mock)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); _ = ag.Run(ctx) }()
	defer func() { cancel(); wg.Wait() }()
	pollCtx, pollCancel := context.WithCancel(context.Background())
	defer pollCancel()
	go srv.RunPoller(pollCtx)

	waitFor(t, 5*time.Second, "controller connects to wait-mode node and pushes config", func() bool {
		u, _ := mock.ListUsers(context.Background(), model.RealityInboundTag)
		return len(u) == 1
	})
	waitFor(t, 4*time.Second, "node online", func() bool {
		var nodes []controller.NodeView
		if api.do("GET", "/api/nodes", nil, &nodes) != 200 || len(nodes) != 1 {
			return false
		}
		return nodes[0].Online && nodes[0].Status != nil && nodes[0].Status.XrayOK
	})
	// Manual drain removes all users, resume restores them.
	if code := api.do("POST", "/api/nodes/"+itoa(nodeResp.Node.ID)+"/drain", map[string]any{"drain": true}, nil); code != 200 {
		t.Fatalf("manual drain: %d", code)
	}
	waitFor(t, 5*time.Second, "manual drain removes users", func() bool {
		u, _ := mock.ListUsers(context.Background(), model.RealityInboundTag)
		if len(u) != 0 {
			return false
		}
		var nodes []controller.NodeView
		if api.do("GET", "/api/nodes", nil, &nodes) != 200 || len(nodes) != 1 {
			return false
		}
		return nodes[0].ManualDrain && nodes[0].Drained
	})
	if code := api.do("POST", "/api/nodes/"+itoa(nodeResp.Node.ID)+"/drain", map[string]any{"drain": false}, nil); code != 200 {
		t.Fatalf("manual resume: %d", code)
	}
	waitFor(t, 5*time.Second, "manual resume restores users", func() bool {
		u, _ := mock.ListUsers(context.Background(), model.RealityInboundTag)
		if len(u) != 1 {
			return false
		}
		var nodes []controller.NodeView
		if api.do("GET", "/api/nodes", nil, &nodes) != 200 || len(nodes) != 1 {
			return false
		}
		return !nodes[0].ManualDrain && !nodes[0].Drained
	})
}
