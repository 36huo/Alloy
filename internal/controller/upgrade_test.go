package controller_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"alloy/internal/controller"
	"alloy/internal/model"
	"alloy/internal/store"
)

func TestNodeUpgradeAPI(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	hash, err := controller.HashPasswordForInit("testpass")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.CreateAdmin("admin", hash); err != nil {
		t.Fatal(err)
	}

	sha := strings.Repeat("b", 64)
	asset := "alloy-agent-linux-amd64"
	releaseSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v9.9.9/SHA256SUMS" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(sha + "  " + asset + "\n" + strings.Repeat("c", 64) + "  other\n"))
	}))
	defer releaseSrv.Close()

	gotCh := make(chan model.UpgradeRequest, 1)
	nodeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/upgrade" {
			http.NotFound(w, r)
			return
		}
		var req model.UpgradeRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		gotCh <- req
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(model.UpgradeResponse{Accepted: true, Version: req.Version})
	}))
	defer nodeSrv.Close()

	srv := controller.NewServer(st, "v9.9.9")
	srv.SetReleaseBase(releaseSrv.URL)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	api := newAPIClient(t, ts.URL)
	if code := api.do("POST", "/api/login", map[string]string{"username": "admin", "password": "testpass"}, nil); code != 200 {
		t.Fatalf("login: %d", code)
	}
	var settings struct {
		ControllerPublicKey string `json:"controller_public_key"`
	}
	if code := api.do("GET", "/api/settings", nil, &settings); code != 200 || settings.ControllerPublicKey == "" {
		t.Fatalf("settings: %d %+v", code, settings)
	}
	node := &model.Node{
		Name: "up-1", PublicHost: "203.0.113.10", PublicPort: 443,
		APIURL: nodeSrv.URL, APIToken: "node-token-123456", Enabled: true, NodeType: model.NodeTypeFull,
		ProviderResetTime: "00:00", ProviderCountMode: "both", ProviderDrainPercent: 90,
	}
	nodeID, err := st.CreateNode(node)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertNodeStatus(&model.NodeStatus{
		NodeID: nodeID, LastSeen: time.Now().Unix(), AgentVersion: "v0.3.2", AgentArch: "amd64",
	}); err != nil {
		t.Fatal(err)
	}
	var resp struct {
		Accept bool   `json:"accepted"`
		Code   string `json:"version"`
	}
	if code := api.do("POST", "/api/nodes/"+itoa(nodeID)+"/upgrade", nil, &resp); code != http.StatusAccepted || !resp.Accept || resp.Code != "v9.9.9" {
		t.Fatalf("upgrade request: code=%d resp=%+v", code, resp)
	}
	var up model.UpgradeRequest
	select {
	case up = <-gotCh:
	case <-time.After(3 * time.Second):
		t.Fatal("node did not receive upgrade request")
	}
	if up.NodeID != nodeID || up.Version != "v9.9.9" || up.SHA256 != sha ||
		up.URL != releaseSrv.URL+"/v9.9.9/"+asset {
		t.Fatalf("unexpected upgrade instruction: %+v", up)
	}
	pub, err := model.DecodePublicKey(settings.ControllerPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := model.VerifyUpgrade(pub, up); err != nil {
		t.Fatalf("upgrade instruction signature invalid: %v", err)
	}
}
