package agent

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"alloy/internal/model"
	"alloy/internal/xrayapi"
)

func TestWaitModeAuthAndNodeIDAssignment(t *testing.T) {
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
	if code, _ := doReq(nil); code != 401 {
		t.Fatalf("no auth should be 401, got %d", code)
	}
	if code, _ := doReq(map[string]string{"X-Alloy-Cluster-Secret": "wrong", "X-Alloy-Node-ID": "7"}); code != 401 {
		t.Fatalf("wrong secret should be 401, got %d", code)
	}
	if code, _ := doReq(map[string]string{"X-Alloy-Cluster-Secret": "wait-secret"}); code != 401 {
		t.Fatalf("missing node id should be 401, got %d", code)
	}
	code, h := doReq(map[string]string{"X-Alloy-Cluster-Secret": "wait-secret", "X-Alloy-Node-ID": "7"})
	if code != 200 || h.NodeID != 7 || h.APIToken != "local-generated-token" {
		t.Fatalf("wait mode auth failed: code=%d node_id=%d token=%q", code, h.NodeID, h.APIToken)
	}
	if code, _ := doReq(map[string]string{"X-Alloy-Cluster-Secret": "wait-secret", "X-Alloy-Node-ID": "8"}); code != 401 {
		t.Fatalf("mismatched node id should be 401, got %d", code)
	}
}
