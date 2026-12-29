package agent_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"alloy/internal/agent"
	"alloy/internal/model"
	"alloy/internal/xrayapi"
)

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func waitFor(t *testing.T, timeout time.Duration, desc string, fn func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if fn() {
			return
		}
		time.Sleep(30 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s", desc)
}

func doJSON(t *testing.T, method, url, token, clusterSecret string, in any, out any) int {
	t.Helper()
	var body io.Reader
	if in != nil {
		b, _ := json.Marshal(in)
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, url, body)
	if err != nil {
		t.Fatal(err)
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if clusterSecret != "" {
		req.Header.Set("X-Alloy-Cluster-Secret", clusterSecret)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	if out != nil && resp.StatusCode == 200 {
		if err := json.Unmarshal(data, out); err != nil {
			t.Fatalf("decode %s: %v: %s", url, err, data)
		}
	}
	if resp.StatusCode >= 400 {
		t.Logf("%s %s -> %d: %s", method, url, resp.StatusCode, data)
	}
	return resp.StatusCode
}

func TestPeerConfigAndLedgerSync(t *testing.T) {
	p1, p2 := freePort(t), freePort(t)
	addr1 := "127.0.0.1:" + itoa(p1)
	addr2 := "127.0.0.1:" + itoa(p2)
	key := base64.StdEncoding.EncodeToString(make([]byte, 16))
	ctrlPub, ctrlPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}

	makeAgent := func(id int64, token, listen string, simulate bool) (*agent.Agent, *xrayapi.Mock) {
		mock := xrayapi.NewMock(simulate)
		cfg := agent.DefaultConfig()
		cfg.NodeID = id
		cfg.APIToken = token
		cfg.ControllerPublicKey = model.EncodePublicKey(ctrlPub)
		cfg.Listen = listen
		cfg.StateDir = t.TempDir()
		cfg.StatsInterval = 80 * time.Millisecond
		cfg.ReconcileInterval = 80 * time.Millisecond
		cfg.SyncInterval = 100 * time.Millisecond
		cfg.Version = "test"
		a, err := agent.NewWithBackend(cfg, mock)
		if err != nil {
			t.Fatal(err)
		}
		return a, mock
	}
	a1, m1 := makeAgent(1, "tok1", addr1, true)
	a2, m2 := makeAgent(2, "tok2", addr2, true)
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); _ = a1.Run(ctx) }()
	go func() { defer wg.Done(); _ = a2.Run(ctx) }()
	defer func() { cancel(); wg.Wait() }()
	waitFor(t, 3*time.Second, "agent APIs up", func() bool {
		var h model.Health
		return doJSON(t, "GET", "http://"+addr1+"/v1/health", "tok1", "", nil, &h) == 200 &&
			doJSON(t, "GET", "http://"+addr2+"/v1/health", "tok2", "", nil, &h) == 200
	})
	var ha, hb model.Health
	if doJSON(t, "GET", "http://"+addr1+"/v1/health", "tok1", "", nil, &ha) != 200 ||
		doJSON(t, "GET", "http://"+addr2+"/v1/health", "tok2", "", nil, &hb) != 200 ||
		ha.SyncPublicKey == "" || hb.SyncPublicKey == "" {
		t.Fatalf("agents should report sync public keys: %+v %+v", ha, hb)
	}
	payload := model.ConfigPayload{
		Version:  1,
		Settings: model.ConfigSettings{DefaultResetDay: 1, Timezone: "UTC"},
		Users: []model.ConfigUser{{
			ID: 1, Username: "alice", UUID: "11111111-2222-4333-8444-555555555555",
			SSKey: key, Enabled: true, QuotaBytes: 0,
		}},
		Nodes: []model.ConfigNode{
			{ID: 1, Name: "n1", APIURL: "http://" + addr1, SyncPublicKey: ha.SyncPublicKey},
			{ID: 2, Name: "n2", APIURL: "http://" + addr2, SyncPublicKey: hb.SyncPublicKey},
		},
	}
	sc, err := model.SignConfig(ctrlPriv, payload)
	if err != nil {
		t.Fatal(err)
	}

	// Reject a config with a bad signature.
	bad := sc
	bad.Signature = "deadbeef"
	if code := doJSON(t, "PUT", "http://"+addr1+"/v1/config", "tok1", "", bad, nil); code != 400 {
		t.Fatalf("bad signature: got status %d", code)
	}

	// Config goes only through the authenticated Controller API, not peer sync.
	var pr model.PutConfigResponse
	if code := doJSON(t, "PUT", "http://"+addr1+"/v1/config", "tok1", "", sc, &pr); code != 200 || !pr.Updated || pr.AppliedVersion != 1 {
		t.Fatalf("push config node1: code=%d resp=%+v", code, pr)
	}
	waitFor(t, 3*time.Second, "user on node1", func() bool {
		r1, _ := m1.ListUsers(context.Background(), model.RealityInboundTag)
		return len(r1) == 1
	})
	time.Sleep(500 * time.Millisecond)
	var h2 model.Health
	if doJSON(t, "GET", "http://"+addr2+"/v1/health", "tok2", "", nil, &h2) != 200 || h2.ConfigVersion != 0 {
		t.Fatalf("node2 should not receive config from peer sync, h=%+v", h2)
	}
	r2, _ := m2.ListUsers(context.Background(), model.RealityInboundTag)
	if len(r2) != 0 {
		t.Fatalf("node2 should not have users before its own config push, got %v", r2)
	}
	// Push config to node2 as well.
	if code := doJSON(t, "PUT", "http://"+addr2+"/v1/config", "tok2", "", sc, &pr); code != 200 || !pr.Updated {
		t.Fatalf("push config node2: code=%d", code)
	}
	waitFor(t, 4*time.Second, "users on both nodes", func() bool {
		r1, _ := m1.ListUsers(context.Background(), model.RealityInboundTag)
		r2, _ := m2.ListUsers(context.Background(), model.RealityInboundTag)
		return len(r1) == 1 && len(r2) == 1
	})

	// Both nodes generate traffic; ledgers should converge across peers.
	waitFor(t, 5*time.Second, "ledger from node1 appears on node2", func() bool {
		var u model.UsageResponse
		if doJSON(t, "GET", "http://"+addr2+"/v1/usage", "tok2", "", nil, &u) != 200 {
			return false
		}
		var from1, from2 uint64
		for _, e := range u.Ledger {
			if e.UserID != 1 {
				continue
			}
			if e.OriginID == 1 {
				from1 += e.Uplink + e.Downlink
			}
			if e.OriginID == 2 {
				from2 += e.Uplink + e.Downlink
			}
		}
		return from1 > 0 && from2 > 0
	})
	waitFor(t, 5*time.Second, "ledger from node2 appears on node1", func() bool {
		var u model.UsageResponse
		if doJSON(t, "GET", "http://"+addr1+"/v1/usage", "tok1", "", nil, &u) != 200 {
			return false
		}
		var from2 uint64
		for _, e := range u.Ledger {
			if e.OriginID == 2 && e.UserID == 1 {
				from2 += e.Uplink + e.Downlink
			}
		}
		return from2 > 0
	})

	// Health should expose peer sync status and matching ledger digests after convergence.
	waitFor(t, 5*time.Second, "sync status and ledger digests converge", func() bool {
		var h1, h2 model.Health
		if doJSON(t, "GET", "http://"+addr1+"/v1/health", "tok1", "", nil, &h1) != 200 ||
			doJSON(t, "GET", "http://"+addr2+"/v1/health", "tok2", "", nil, &h2) != 200 {
			return false
		}
		if h1.LedgerDigest == "" || h1.LedgerDigest != h2.LedgerDigest {
			return false
		}
		if len(h1.SyncPeers) != 1 || len(h2.SyncPeers) != 1 {
			return false
		}
		p1, p2 := h1.SyncPeers[0], h2.SyncPeers[0]
		return p1.NodeID == 2 && p1.OK && p1.LastSuccess > 0 && p1.PeerConfigVersion == 1 && p1.PeerLedgerEntries > 0 && p1.PeerLedgerDigest != "" &&
			p2.NodeID == 1 && p2.OK && p2.LastSuccess > 0 && p2.PeerConfigVersion == 1 && p2.PeerLedgerEntries > 0 && p2.PeerLedgerDigest != ""
	})

	// Unauthorized sync must fail.
	if code := doJSON(t, "POST", "http://"+addr1+"/v1/sync", "", "", model.SyncRequest{NodeID: 2}, nil); code != 403 {
		t.Fatalf("sync without signature: got %d", code)
	}
}

func itoa(v int) string {
	b, _ := json.Marshal(v)
	return string(b)
}
