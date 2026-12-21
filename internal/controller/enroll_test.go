package controller_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"alloy/internal/controller"
	"alloy/internal/model"
	"alloy/internal/store"
)

func TestNodeEnroll(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	srv := controller.NewServer(st, "test")
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	secret, _ := st.ClusterSecret()

	body, _ := json.Marshal(map[string]any{
		"name": "edge-1", "hostname": "edge-host",
		"public_host": "203.0.113.50", "reality_sni": "www.microsoft.com", "shadowtls_sni": "www.cloudflare.com",
	})
	// wrong secret
	req, _ := http.NewRequest("POST", ts.URL+"/api/node/enroll", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Alloy-Cluster-Secret", "wrong")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("wrong secret: got %d", resp.StatusCode)
	}
	// valid enrollment
	req, _ = http.NewRequest("POST", ts.URL+"/api/node/enroll", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Alloy-Cluster-Secret", secret)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("enroll status %d", resp.StatusCode)
	}
	var out struct {
		Node        model.Node     `json:"node"`
		Token       string         `json:"token"`
		AgentConfig map[string]any `json:"agent_config"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	if out.Node.ID == 0 || out.Token == "" || out.AgentConfig["api_token"] != out.Token || out.AgentConfig["cluster_secret"] != secret {
		t.Fatalf("unexpected enroll response: %+v", out)
	}
	if out.Node.APIURL != "http://203.0.113.50:8848" || out.Node.PublicPort != 443 {
		t.Fatalf("unexpected defaults: %+v", out.Node)
	}
	nodes, _ := st.ListNodes()
	if len(nodes) != 1 || nodes[0].Name != "edge-1" {
		t.Fatalf("node not stored: %+v", nodes)
	}
	if nodes[0].ProviderCountMode != "both" || nodes[0].ProviderDrainPercent != 90 || nodes[0].ProviderResetTime != "00:00" {
		t.Fatalf("provider defaults missing: %+v", nodes[0])
	}
}
