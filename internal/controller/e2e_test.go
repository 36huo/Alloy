package controller_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"alloy/internal/agent"
	"alloy/internal/controller"
	"alloy/internal/model"
	"alloy/internal/store"
	"alloy/internal/xrayapi"

	"gopkg.in/yaml.v3"
)

type apiClient struct {
	t    *testing.T
	base string
	c    *http.Client
}

func newAPIClient(t *testing.T, base string) *apiClient {
	jar, _ := cookiejar.New(nil)
	return &apiClient{t: t, base: base, c: &http.Client{Jar: jar, Timeout: 5 * time.Second}}
}

func (a *apiClient) do(method, path string, body any, out any) int {
	a.t.Helper()
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			a.t.Fatal(err)
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, a.base+path, r)
	if err != nil {
		a.t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := a.c.Do(req)
	if err != nil {
		a.t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	if out != nil && resp.StatusCode >= 200 && resp.StatusCode < 300 {
		if err := json.Unmarshal(data, out); err != nil {
			a.t.Fatalf("%s %s: decode: %v: %s", method, path, err, data)
		}
	}
	if resp.StatusCode >= 400 {
		a.t.Logf("%s %s -> %d: %s", method, path, resp.StatusCode, data)
	}
	return resp.StatusCode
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

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func agentTokenGet(t *testing.T, url, token string, out any) int {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, url, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0
	}
	defer resp.Body.Close()
	if out != nil && resp.StatusCode == 200 {
		_ = json.NewDecoder(resp.Body).Decode(out)
	}
	return resp.StatusCode
}

func TestEndToEndDistributed(t *testing.T) {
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

	// Create node pointing at the agent's future API address.
	var nodeResp struct {
		Node  model.Node `json:"node"`
		Token string     `json:"token"`
	}
	code := api.do("POST", "/api/nodes", map[string]any{
		"name":                 "tokyo-1",
		"public_host":          "203.0.113.10",
		"reality_sni":          "www.microsoft.com",
		"shadowtls_sni":        "www.cloudflare.com",
		"shadowtls_password":   "outer-secret-password",
		"api_url":              agentURL,
		"provider_quota_bytes": 0,
	}, &nodeResp)
	if code != 200 || nodeResp.Token == "" {
		t.Fatalf("create node: %d", code)
	}
	secret, _ := st.ClusterSecret()
	if secret == "" {
		t.Fatal("cluster secret missing")
	}

	// Create two users: alice will hit quota, bob stays active.
	var aliceResp struct {
		User            model.UserView `json:"user"`
		InitialPassword string         `json:"initial_password"`
	}
	if code := api.do("POST", "/api/users", map[string]any{"username": "alice", "enabled": true, "quota_bytes": 0}, &aliceResp); code != 200 {
		t.Fatalf("create alice: %d", code)
	}
	aliceID := aliceResp.User.ID
	if aliceResp.InitialPassword == "" {
		t.Fatal("alice initial password missing")
	}
	var bobResp struct {
		User            model.UserView `json:"user"`
		InitialPassword string         `json:"initial_password"`
	}
	if code := api.do("POST", "/api/users", map[string]any{"username": "bob", "enabled": true, "quota_bytes": 0}, &bobResp); code != 200 {
		t.Fatalf("create bob: %d", code)
	}
	bobID := bobResp.User.ID
	if bobResp.InitialPassword == "" {
		t.Fatal("bob initial password missing")
	}

	// Start controller poller.
	pollCtx, pollCancel := context.WithCancel(context.Background())
	defer pollCancel()
	go srv.RunPoller(pollCtx)

	// Start agent with mock xray.
	mock := xrayapi.NewMock(true)
	stateDir := t.TempDir()
	cfg := agent.DefaultConfig()
	cfg.NodeID = nodeResp.Node.ID
	cfg.APIToken = nodeResp.Token
	cfg.ClusterSecret = secret
	cfg.Listen = "127.0.0.1:" + itoa(int64(agentPort))
	cfg.StateDir = stateDir
	cfg.StatsInterval = 80 * time.Millisecond
	cfg.ReconcileInterval = 80 * time.Millisecond
	cfg.SyncInterval = 200 * time.Millisecond
	cfg.Version = "test"
	ag, err := agent.NewWithBackend(cfg, mock)
	if err != nil {
		t.Fatal(err)
	}
	agentCtx, agentCancel := context.WithCancel(context.Background())
	var agentWG sync.WaitGroup
	agentWG.Add(1)
	go func() { defer agentWG.Done(); _ = ag.Run(agentCtx) }()
	defer func() { agentCancel(); agentWG.Wait() }()

	// Agent should receive signed config from controller and push both users into both inbounds.
	waitFor(t, 5*time.Second, "users pushed via leader config", func() bool {
		r, _ := mock.ListUsers(context.Background(), model.RealityInboundTag)
		s, _ := mock.ListUsers(context.Background(), model.SSInboundTag)
		return len(r) == 2 && len(s) == 2
	})

	// Daily usage is recorded from ledger deltas against persisted high-water marks.
	waitFor(t, 5*time.Second, "daily user usage recorded", func() bool {
		var d struct {
			Days []struct {
				UserTotal int64 `json:"user_total"`
			} `json:"days"`
		}
		if api.do("GET", "/api/stats/daily?days=1", nil, &d) != 200 {
			return false
		}
		return len(d.Days) == 1 && d.Days[0].UserTotal > 0
	})

	// Controller records the agent's per-node sync public key from health.
	waitFor(t, 3*time.Second, "controller records sync public key", func() bool {
		var nv struct {
			SyncPublicKey string `json:"sync_public_key"`
		}
		if api.do("GET", "/api/nodes/"+itoa(nodeResp.Node.ID), nil, &nv) != 200 {
			return false
		}
		return nv.SyncPublicKey != ""
	})

	// Usage should reach the controller through GET /v1/usage.
	waitFor(t, 5*time.Second, "usage pulled by controller", func() bool {
		var views []model.UserView
		if api.do("GET", "/api/users", nil, &views) != 200 {
			return false
		}
		for _, v := range views {
			if v.ID == aliceID && v.UsedBytes > 0 {
				return true
			}
		}
		return false
	})

	// Before the user configures a matching User-Agent, the default Go UA is rejected with 403.
	resp, err := http.Get(ts.URL + "/api/sub/" + bobResp.User.SubToken + "/clash")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected UA-mismatch subscription 403, got %d", resp.StatusCode)
	}
	// Unknown token must look identical to an existing-token rejection (bare 403).
	unknownResp, err := http.Get(ts.URL + "/api/sub/this-token-does-not-exist/clash")
	if err != nil {
		t.Fatal(err)
	}
	unknownBody, _ := io.ReadAll(unknownResp.Body)
	unknownResp.Body.Close()
	if unknownResp.StatusCode != http.StatusForbidden || len(unknownBody) != 0 {
		t.Fatalf("unknown token should get bare 403, got status=%d body=%q", unknownResp.StatusCode, unknownBody)
	}

	// Weak passwords are rejected; repeated failed logins are rate limited.
	if code := api.do("POST", "/api/users", map[string]any{"username": "weakpw", "password": "1234567", "enabled": true}, nil); code != 400 {
		t.Fatalf("short password should be rejected, got %d", code)
	}
	for i := 0; i < 10; i++ {
		if code := api.do("POST", "/api/login", map[string]string{"username": "ghost-admin", "password": "wrong-password"}, nil); code != http.StatusUnauthorized {
			t.Fatalf("failed login %d should be 401, got %d", i, code)
		}
	}
	if code := api.do("POST", "/api/login", map[string]string{"username": "ghost-admin", "password": "wrong-password"}, nil); code != http.StatusTooManyRequests {
		t.Fatalf("rate limited login should be 429, got %d", code)
	}

	// User self-service login.
	uapi := newAPIClient(t, ts.URL)
	if code := uapi.do("POST", "/api/user/login", map[string]string{"username": "bob", "password": "wrong"}, nil); code != http.StatusUnauthorized {
		t.Fatalf("wrong user password: %d", code)
	}
	if code := uapi.do("POST", "/api/user/login", map[string]string{"username": "bob", "password": bobResp.InitialPassword}, nil); code != 200 {
		t.Fatalf("user login: %d", code)
	}
	var meResp struct {
		View         model.UserView `json:"view"`
		Subscription struct {
			ClashPath  string `json:"clash_path"`
			SurgePath  string `json:"surge_path"`
			V2raynPath string `json:"v2rayn_path"`
			ExpiresAt  int64  `json:"expires_at"`
			Active     bool   `json:"active"`
			UAFilter   string `json:"ua_filter"`
		} `json:"subscription"`
	}
	if code := uapi.do("GET", "/api/user/me", nil, &meResp); code != 200 {
		t.Fatalf("user me: %d", code)
	}
	if meResp.View.Username != "bob" || !meResp.Subscription.Active {
		t.Fatalf("unexpected initial me: %+v", meResp)
	}
	if len(meResp.Subscription.UAFilter) != 8 {
		t.Fatalf("default UA filter should be 8 digits, got %q", meResp.Subscription.UAFilter)
	}
	for _, c := range meResp.Subscription.UAFilter {
		if c < '0' || c > '9' {
			t.Fatalf("default UA filter should be digits, got %q", meResp.Subscription.UAFilter)
		}
	}
	var uaResp struct {
		Subscription struct {
			UAFilter string `json:"ua_filter"`
		} `json:"subscription"`
	}
	if code := uapi.do("PUT", "/api/user/subscription/ua", map[string]string{"ua_filter": "Go-http-client/1.1"}, &uaResp); code != 200 || uaResp.Subscription.UAFilter != "Go-http-client/1.1" {
		t.Fatalf("set test ua filter: %d %+v", code, uaResp)
	}

	// Renew generates a 30-minute subscription link.
	var renewResp struct {
		Subscription struct {
			ClashPath  string `json:"clash_path"`
			SurgePath  string `json:"surge_path"`
			V2raynPath string `json:"v2rayn_path"`
			ExpiresAt  int64  `json:"expires_at"`
			Active     bool   `json:"active"`
		} `json:"subscription"`
		Rotated bool `json:"rotated"`
	}
	nowUnix := time.Now().Unix()
	if code := uapi.do("POST", "/api/user/subscription/renew", nil, &renewResp); code != 200 {
		t.Fatalf("user renew: %d", code)
	}
	if !renewResp.Subscription.Active || renewResp.Rotated {
		t.Fatalf("unexpected renew response: %+v", renewResp)
	}
	if renewResp.Subscription.ExpiresAt != 0 {
		t.Fatalf("subscription links should not expire, got expires_at=%d", renewResp.Subscription.ExpiresAt)
	}
	subPath := renewResp.Subscription.ClashPath
	if subPath != "/api/sub/"+bobResp.User.SubToken+"/clash" {
		t.Fatalf("renew must keep the existing subscription address, got %q", subPath)
	}
	if !strings.HasPrefix(subPath, "/api/sub/") || !strings.HasSuffix(subPath, "/clash") {
		t.Fatalf("unexpected clash path %q", subPath)
	}
	if renewResp.Subscription.SurgePath == "" || renewResp.Subscription.V2raynPath == "" {
		t.Fatalf("missing format paths: %+v", renewResp.Subscription)
	}

	// Clash YAML: VLESS-only, valid YAML, contains reality options and no ShadowTLS/SS.
	resp, err = http.Get(ts.URL + subPath)
	if err != nil {
		t.Fatal(err)
	}
	clashBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("clash subscription status=%d body=%s", resp.StatusCode, clashBody)
	}
	var clashDoc map[string]any
	if err := yaml.Unmarshal(clashBody, &clashDoc); err != nil {
		t.Fatalf("clash yaml invalid: %v\n%s", err, clashBody)
	}
	clashText := string(clashBody)
	for _, want := range []string{
		"type: vless", "reality-opts:", "public-key:", "short-id:", "servername: www.microsoft.com",
		"support-x25519mlkem768: true", "client-fingerprint: chrome",
		"flow: xtls-rprx-vision", "proxy-groups:", "vless@tokyo-1[2x]",
		"external-controller: :50909", "secret: alloy-local-api", "redir-udp: true",
		"rule-providers:", "custom1:", "custom2:", "DOMAIN-SUFFIX,www.baidu.com",
		"DOMAIN-SUFFIX,baidu.com", "IP-CIDR,114.114.114.114/32", "RULE-SET,custom1,自定义1", "自定义1", "自定义2",
		"DOMAIN-SUFFIX,huggingface.co,DIRECT", "DOMAIN-SUFFIX,hf.co,DIRECT", "DOMAIN-SUFFIX,hf-mirror.com,DIRECT",
	} {
		if !strings.Contains(clashText, want) {
			t.Fatalf("clash subscription missing %q:\n%s", want, clashText)
		}
	}
	for _, banned := range []string{"shadowtls", "shadow-tls", "type: ss", "shadowsocks"} {
		if strings.Contains(strings.ToLower(clashText), strings.ToLower(banned)) {
			t.Fatalf("clash subscription unexpectedly contains %q", banned)
		}
	}

	// Surge profile: VLESS-only.
	resp, err = http.Get(ts.URL + renewResp.Subscription.SurgePath)
	if err != nil {
		t.Fatal(err)
	}
	surgeBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	surgeText := string(surgeBody)
	if resp.StatusCode != 200 || !strings.Contains(surgeText, "#!MANAGED-CONFIG ") || !strings.Contains(surgeText, "[Proxy]") ||
		!strings.Contains(surgeText, "vless, 203.0.113.10, 443") || !strings.Contains(surgeText, "reality-public-key=") ||
		!strings.Contains(surgeText, "[Proxy Group]") || !strings.Contains(surgeText, "[Rule]") ||
		!strings.Contains(surgeText, "DOMAIN-SUFFIX,huggingface.co,DIRECT") || !strings.Contains(surgeText, "DOMAIN-SUFFIX,hf.co,DIRECT") {
		t.Fatalf("surge subscription bad: status=%d body=%s", resp.StatusCode, surgeText)
	}
	if strings.Contains(strings.ToLower(surgeText), "shadow-tls") || strings.Contains(strings.ToLower(surgeText), "shadowtls") {
		t.Fatalf("surge subscription unexpectedly contains shadowtls: %s", surgeText)
	}

	// v2rayN: base64 list of vless:// links.
	resp, err = http.Get(ts.URL + renewResp.Subscription.V2raynPath)
	if err != nil {
		t.Fatal(err)
	}
	v2Body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(v2Body)))
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("v2rayn subscription bad: status=%d err=%v body=%s", resp.StatusCode, err, v2Body)
	}
	linkText := string(decoded)
	if !strings.HasPrefix(linkText, "vless://") || !strings.Contains(linkText, "security=reality") ||
		!strings.Contains(linkText, "support-x25519mlkem768=true") ||
		!strings.Contains(linkText, "flow=xtls-rprx-vision") || !strings.Contains(linkText, "pbk=") ||
		!strings.Contains(linkText, "sid=") || !strings.Contains(linkText, "sni=www.microsoft.com") ||
		strings.Contains(strings.ToLower(linkText), "shadow") {
		t.Fatalf("v2rayn link unexpected: %s", linkText)
	}
	for _, line := range strings.Split(strings.TrimSpace(linkText), "\n") {
		if !strings.HasPrefix(line, "vless://") {
			t.Fatalf("v2rayn contains non-vless line: %q", line)
		}
	}

	// Subscription User-Agent limit: exact match required, mismatch returns 403.
	if code := uapi.do("PUT", "/api/user/subscription/ua", map[string]string{"ua_filter": "Clash-Verge/v1.7.0"}, &uaResp); code != 200 {
		t.Fatalf("set ua filter: %d", code)
	}
	if uaResp.Subscription.UAFilter != "Clash-Verge/v1.7.0" {
		t.Fatalf("unexpected ua filter: %q", uaResp.Subscription.UAFilter)
	}
	uaReq, _ := http.NewRequest("GET", ts.URL+subPath, nil)
	uaReq.Header.Set("User-Agent", "curl/8.0")
	uaRespHTTP, err := http.DefaultClient.Do(uaReq)
	if err != nil {
		t.Fatal(err)
	}
	uaDenyBody, _ := io.ReadAll(uaRespHTTP.Body)
	uaRespHTTP.Body.Close()
	if uaRespHTTP.StatusCode != http.StatusForbidden {
		t.Fatalf("disallowed UA should get 403, got %d", uaRespHTTP.StatusCode)
	}
	if len(uaDenyBody) != 0 {
		t.Fatalf("UA rejection should have empty body, got %q", uaDenyBody)
	}
	uaReqPartial, _ := http.NewRequest("GET", ts.URL+subPath, nil)
	uaReqPartial.Header.Set("User-Agent", "Clash-Verge/v1.7")
	uaRespHTTPPartial, err := http.DefaultClient.Do(uaReqPartial)
	if err != nil {
		t.Fatal(err)
	}
	uaRespHTTPPartial.Body.Close()
	if uaRespHTTPPartial.StatusCode != http.StatusForbidden {
		t.Fatalf("partial UA should get 403, got %d", uaRespHTTPPartial.StatusCode)
	}
	uaReq2, _ := http.NewRequest("GET", ts.URL+subPath, nil)
	uaReq2.Header.Set("User-Agent", "Clash-Verge/v1.7.0")
	uaRespHTTP2, err := http.DefaultClient.Do(uaReq2)
	if err != nil {
		t.Fatal(err)
	}
	uaRespHTTP2.Body.Close()
	if uaRespHTTP2.StatusCode != http.StatusOK {
		t.Fatalf("exact UA should get 200, got %d", uaRespHTTP2.StatusCode)
	}
	if code := uapi.do("PUT", "/api/user/subscription/ua", map[string]string{"ua_filter": ""}, &uaResp); code != 400 {
		t.Fatalf("empty ua filter should be rejected, got %d", code)
	}
	if code := uapi.do("PUT", "/api/user/subscription/ua", map[string]string{"ua_filter": "abc"}, &uaResp); code != 400 {
		t.Fatalf("short ua filter should be rejected, got %d", code)
	}
	if code := uapi.do("PUT", "/api/user/subscription/ua", map[string]string{"ua_filter": "Go-http-client/1.1"}, &uaResp); code != 200 || uaResp.Subscription.UAFilter != "Go-http-client/1.1" {
		t.Fatalf("restore test ua filter: %d %+v", code, uaResp)
	}
	resp, err = http.Get(ts.URL + subPath)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("restored UA filter should allow default test UA, got %d", resp.StatusCode)
	}

	// Custom templates: validation and per-user rendering.
	var tplResp struct {
		ClashTemplate        string `json:"clash_template"`
		SurgeTemplate        string `json:"surge_template"`
		DefaultClashTemplate string `json:"default_clash_template"`
		DefaultSurgeTemplate string `json:"default_surge_template"`
	}
	if code := uapi.do("GET", "/api/user/template", nil, &tplResp); code != 200 || tplResp.DefaultClashTemplate == "" || tplResp.DefaultSurgeTemplate == "" || tplResp.ClashTemplate != "" {
		t.Fatalf("get template: code=%d resp=%+v", code, tplResp)
	}
	// Missing required placeholder.
	if code := uapi.do("PUT", "/api/user/template", map[string]string{"clash_template": "mixed-port: 7891\n", "surge_template": ""}, nil); code != 400 {
		t.Fatalf("invalid clash template (no placeholder) should be 400, got %d", code)
	}
	// Broken YAML.
	if code := uapi.do("PUT", "/api/user/template", map[string]string{"clash_template": "{{PROXIES}}\nfoo: [unclosed\n", "surge_template": ""}, nil); code != 400 {
		t.Fatalf("broken yaml template should be 400, got %d", code)
	}
	if code := uapi.do("PUT", "/api/user/template", map[string]string{"surge_template": "[General]\n"}, nil); code != 400 {
		t.Fatalf("surge template without placeholder should be 400, got %d", code)
	}
	customClash := `mixed-port: 7891
{{PROXIES}}
proxy-groups:
  - name: MyGroup
    type: select
    proxies: [{{PROXY_NAMES}}, DIRECT]
rules:
  - MATCH,MyGroup
`
	customSurge := `{{MANAGED_CONFIG}}

[Proxy]
{{PROXY_LINES}}

[Proxy Group]
MySel = select,{{PROXY_NAMES}}

[Rule]
FINAL,MySel
`
	if code := uapi.do("PUT", "/api/user/template", map[string]string{"clash_template": customClash, "surge_template": customSurge}, nil); code != 200 {
		t.Fatalf("save custom templates: %d", code)
	}
	// Clash uses the custom template.
	resp, err = http.Get(ts.URL + renewResp.Subscription.ClashPath)
	if err != nil {
		t.Fatal(err)
	}
	customClashBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	customClashText := string(customClashBody)
	if resp.StatusCode != 200 || !strings.Contains(customClashText, "mixed-port: 7891") || !strings.Contains(customClashText, "name: MyGroup") ||
		!strings.Contains(customClashText, "vless@tokyo-1[2x]") || strings.Contains(customClashText, "external-controller") {
		t.Fatalf("custom clash template not applied: status=%d body=%s", resp.StatusCode, customClashText)
	}
	var customClashDoc map[string]any
	if err := yaml.Unmarshal(customClashBody, &customClashDoc); err != nil {
		t.Fatalf("custom clash yaml invalid: %v", err)
	}
	// Surge uses the custom template.
	resp, err = http.Get(ts.URL + renewResp.Subscription.SurgePath)
	if err != nil {
		t.Fatal(err)
	}
	customSurgeBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	customSurgeText := string(customSurgeBody)
	if resp.StatusCode != 200 || !strings.Contains(customSurgeText, "MySel = select,vless@tokyo-1[2x]") ||
		!strings.Contains(customSurgeText, "vless, 203.0.113.10, 443") || strings.Contains(customSurgeText, "🍎") ||
		!strings.Contains(customSurgeText, "#!MANAGED-CONFIG ") {
		t.Fatalf("custom surge template not applied: status=%d body=%s", resp.StatusCode, customSurgeText)
	}
	// Clearing templates restores built-in output.
	if code := uapi.do("PUT", "/api/user/template", map[string]string{"clash_template": "", "surge_template": ""}, nil); code != 200 {
		t.Fatalf("reset templates: %d", code)
	}
	resp, err = http.Get(ts.URL + renewResp.Subscription.ClashPath)
	if err != nil {
		t.Fatal(err)
	}
	resetClash, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(resetClash), "external-controller: :50909") || strings.Contains(string(resetClash), "MyGroup") {
		t.Fatalf("clash template did not reset: %s", resetClash)
	}

	// Admin default templates apply to users without their own template.
	var adminTpl struct {
		ClashTemplate        string `json:"clash_template"`
		SurgeTemplate        string `json:"surge_template"`
		BuiltinClashTemplate string `json:"builtin_clash_template"`
		BuiltinSurgeTemplate string `json:"builtin_surge_template"`
		ClashIsCustom        bool   `json:"clash_is_custom"`
		SurgeIsCustom        bool   `json:"surge_is_custom"`
	}
	if code := api.do("GET", "/api/templates", nil, &adminTpl); code != 200 || adminTpl.BuiltinClashTemplate == "" || adminTpl.ClashIsCustom || adminTpl.SurgeIsCustom {
		t.Fatalf("get admin templates: code=%d resp=%+v", code, adminTpl)
	}
	if code := api.do("PUT", "/api/templates", map[string]string{"clash_template": "mixed-port: 7900\n", "surge_template": ""}, nil); code != 400 {
		t.Fatalf("invalid admin clash template should be 400, got %d", code)
	}
	adminClash := `mixed-port: 7900
{{PROXIES}}
proxy-groups:
  - name: AdminGroup
    type: select
    proxies: [{{PROXY_NAMES}}]
rules:
  - MATCH,AdminGroup
`
	adminSurge := `{{MANAGED_CONFIG}}

[Proxy]
{{PROXY_LINES}}

[Proxy Group]
AdminSel = select,{{PROXY_NAMES}}

[Rule]
FINAL,AdminSel
`
	if code := api.do("PUT", "/api/templates", map[string]string{"clash_template": adminClash, "surge_template": adminSurge}, nil); code != 200 {
		t.Fatalf("save admin templates: %d", code)
	}
	resp, err = http.Get(ts.URL + renewResp.Subscription.ClashPath)
	if err != nil {
		t.Fatal(err)
	}
	adminClashBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(adminClashBody), "mixed-port: 7900") || !strings.Contains(string(adminClashBody), "name: AdminGroup") {
		t.Fatalf("admin clash default not applied: status=%d body=%s", resp.StatusCode, adminClashBody)
	}
	resp, err = http.Get(ts.URL + renewResp.Subscription.SurgePath)
	if err != nil {
		t.Fatal(err)
	}
	adminSurgeBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(adminSurgeBody), "AdminSel = select,vless@tokyo-1[2x]") {
		t.Fatalf("admin surge default not applied: status=%d body=%s", resp.StatusCode, adminSurgeBody)
	}
	// A user's own template still overrides the admin default.
	userClash := `mixed-port: 7893
{{PROXIES}}
proxy-groups:
  - name: UserGroup
    type: select
    proxies: [{{PROXY_NAMES}}]
rules:
  - MATCH,UserGroup
`
	if code := uapi.do("PUT", "/api/user/template", map[string]string{"clash_template": userClash, "surge_template": ""}, nil); code != 200 {
		t.Fatalf("user override template: %d", code)
	}
	resp, err = http.Get(ts.URL + renewResp.Subscription.ClashPath)
	if err != nil {
		t.Fatal(err)
	}
	overrideBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(overrideBody), "mixed-port: 7893") || strings.Contains(string(overrideBody), "AdminGroup") {
		t.Fatalf("user template should override admin default: %s", overrideBody)
	}
	// Clear user override; admin default applies again.
	if code := uapi.do("PUT", "/api/user/template", map[string]string{"clash_template": "", "surge_template": ""}, nil); code != 200 {
		t.Fatalf("clear user template: %d", code)
	}
	// Reset admin templates.
	if code := api.do("PUT", "/api/templates", map[string]string{"clash_template": "", "surge_template": ""}, nil); code != 200 {
		t.Fatalf("reset admin templates: %d", code)
	}
	resp, err = http.Get(ts.URL + renewResp.Subscription.ClashPath)
	if err != nil {
		t.Fatal(err)
	}
	builtinAgain, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(builtinAgain), "external-controller: :50909") || strings.Contains(string(builtinAgain), "AdminGroup") {
		t.Fatalf("admin template reset failed: %s", builtinAgain)
	}

	// User can see per-node usage for the current cycle.
	var usageResp struct {
		UsedBytes int64 `json:"used_bytes"`
		Nodes     []struct {
			NodeID   int64  `json:"node_id"`
			NodeName string `json:"node_name"`
			Total    int64  `json:"total"`
			Online   bool   `json:"online"`
		} `json:"nodes"`
	}
	waitFor(t, 4*time.Second, "user sees per-node usage", func() bool {
		if uapi.do("GET", "/api/user/usage", nil, &usageResp) != 200 {
			return false
		}
		return usageResp.UsedBytes > 0 && len(usageResp.Nodes) == 1 && usageResp.Nodes[0].NodeID == nodeResp.Node.ID && usageResp.Nodes[0].Total > 0
	})

	// Subscription links no longer expire: an old sub_expires_at value must not
	// invalidate the token; only an explicit rotate generates a new address.
	subToken := strings.Split(strings.TrimPrefix(subPath, "/api/sub/"), "/")[0]
	if err := st.UpdateUserSubscription(bobID, subToken, nowUnix-10); err != nil {
		t.Fatal(err)
	}
	resp, err = http.Get(ts.URL + subPath)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("subscription should ignore legacy expiry, got %d", resp.StatusCode)
	}
	var renew2 struct {
		Subscription struct {
			ClashPath string `json:"clash_path"`
		} `json:"subscription"`
		Rotated bool `json:"rotated"`
	}
	if code := uapi.do("POST", "/api/user/subscription/renew", nil, &renew2); code != 200 || renew2.Rotated || renew2.Subscription.ClashPath != subPath {
		t.Fatalf("renew must keep subscription address: code=%d resp=%+v", code, renew2)
	}
	resp, err = http.Get(ts.URL + renew2.Subscription.ClashPath)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("renewed subscription failed: %d", resp.StatusCode)
	}
	var rotateResp struct {
		Subscription struct {
			ClashPath string `json:"clash_path"`
		} `json:"subscription"`
	}
	if code := uapi.do("POST", "/api/user/subscription/rotate", nil, &rotateResp); code != 200 ||
		rotateResp.Subscription.ClashPath == subPath || !strings.HasPrefix(rotateResp.Subscription.ClashPath, "/api/sub/") {
		t.Fatalf("explicit rotate should change subscription address: code=%d resp=%+v", code, rotateResp)
	}
	resp, err = http.Get(ts.URL + rotateResp.Subscription.ClashPath)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("rotated subscription failed: %d", resp.StatusCode)
	}
	// Admin detail shows per-node usage instead of subscription links, and
	// rotate must have changed the user's UUID/SSKey as well.
	var adminDetail struct {
		User        model.UserView `json:"user"`
		UsageByNode []struct {
			NodeID int64 `json:"node_id"`
			Total  int64 `json:"total"`
		} `json:"usage_by_node"`
	}
	if code := api.do("GET", "/api/users/"+itoa(bobID), nil, &adminDetail); code != 200 {
		t.Fatalf("admin user detail: %d", code)
	}
	if adminDetail.User.UUID == bobResp.User.UUID || adminDetail.User.SSKey == bobResp.User.SSKey {
		t.Fatalf("rotate did not generate new UUID/SSKey")
	}
	if len(adminDetail.UsageByNode) != 1 || adminDetail.UsageByNode[0].NodeID != nodeResp.Node.ID || adminDetail.UsageByNode[0].Total <= 0 {
		t.Fatalf("admin detail per-node usage unexpected: %+v", adminDetail.UsageByNode)
	}
	waitFor(t, 4*time.Second, "agent applies rotated UUID/SSKey", func() bool {
		r, ok := mock.GetUserSpec(context.Background(), model.RealityInboundTag, model.RealityEmail(bobID))
		if !ok || r.UUID != adminDetail.User.UUID {
			return false
		}
		ss, ok := mock.GetUserSpec(context.Background(), model.SSInboundTag, model.SSEmail(bobID))
		return ok && ss.SSKey == adminDetail.User.SSKey
	})
	// Admin credential reset rotates UUID, SSKey and sub token as well.
	oldUUID, oldSSKey, oldToken := adminDetail.User.UUID, adminDetail.User.SSKey, adminDetail.User.SubToken
	if code := api.do("POST", "/api/users/"+itoa(bobID)+"/reset-credentials", nil, nil); code != 200 {
		t.Fatalf("admin reset credentials: %d", code)
	}
	if code := api.do("GET", "/api/users/"+itoa(bobID), nil, &adminDetail); code != 200 {
		t.Fatalf("admin detail after reset: %d", code)
	}
	if adminDetail.User.UUID == oldUUID || adminDetail.User.SSKey == oldSSKey || adminDetail.User.SubToken == oldToken {
		t.Fatalf("admin reset did not rotate all credentials")
	}
	waitFor(t, 4*time.Second, "agent applies admin-reset UUID/SSKey", func() bool {
		r, ok := mock.GetUserSpec(context.Background(), model.RealityInboundTag, model.RealityEmail(bobID))
		return ok && r.UUID == adminDetail.User.UUID
	})

	// User portal page is served.
	resp, err = http.Get(ts.URL + "/user")
	if err != nil {
		t.Fatal(err)
	}
	page, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(page), "用户中心") {
		t.Fatalf("user page bad: %d", resp.StatusCode)
	}

	// Simulate leader going offline, then test local quota enforcement and accounting.
	pollCancel()
	time.Sleep(150 * time.Millisecond) // let poller stop

	// Verify the agent keeps accounting while leader is offline.
	var u1 model.UsageResponse
	waitFor(t, 3*time.Second, "first agent usage snapshot", func() bool {
		if agentTokenGet(t, agentURL+"/v1/usage", nodeResp.Token, &u1) != 200 || len(u1.Ledger) == 0 {
			return false
		}
		var total uint64
		for _, e := range u1.Ledger {
			total += e.Uplink + e.Downlink
		}
		return total > 0
	})
	var beforeTraffic uint64
	for _, e := range u1.Ledger {
		beforeTraffic += e.Uplink + e.Downlink
	}
	waitFor(t, 3*time.Second, "ledger grows while leader offline", func() bool {
		var u2 model.UsageResponse
		if agentTokenGet(t, agentURL+"/v1/usage", nodeResp.Token, &u2) != 200 {
			return false
		}
		var total uint64
		for _, e := range u2.Ledger {
			total += e.Uplink + e.Downlink
		}
		return total > beforeTraffic
	})

	// Local quota enforcement: expire alice locally by setting her quota to 0? Instead,
	// exploit that config was already pushed; write a tiny quota only needs leader, so
	// restart the poller briefly to push a small quota, then take leader offline again.
	// (This keeps the test deterministic while still proving node-side enforcement.)
	pollCtx2, pollCancel2 := context.WithCancel(context.Background())
	go srv.RunPoller(pollCtx2)
	if code := api.do("PUT", "/api/users/"+itoa(aliceID), map[string]any{
		"username": "alice", "enabled": true, "quota_bytes": 1, "reset_day": 0, "expires_at": 0,
	}, nil); code != 200 {
		t.Fatalf("update alice quota: %d", code)
	}
	targetVer := st.ConfigVersion()
	// Wait until the agent has adopted the new config, then take the leader offline
	// again. Enforcement after this point happens purely locally.
	waitFor(t, 4*time.Second, "agent adopts quota config", func() bool {
		var h model.Health
		if agentTokenGet(t, agentURL+"/v1/health", nodeResp.Token, &h) != 200 {
			return false
		}
		return h.ConfigVersion >= targetVer
	})
	pollCancel2()

	// Wait until agent removes alice (blocked) but keeps bob from its local ledger view.
	waitFor(t, 5*time.Second, "alice removed by local quota", func() bool {
		r, _ := mock.ListUsers(context.Background(), model.RealityInboundTag)
		if len(r) != 1 {
			return false
		}
		return r[0] == model.RealityEmail(bobID)
	})
	// No controller polling now; verify alice stays removed and bob stays active while
	// agent continues operating offline.
	time.Sleep(500 * time.Millisecond)
	r, _ := mock.ListUsers(context.Background(), model.RealityInboundTag)
	if len(r) != 1 || r[0] != model.RealityEmail(bobID) {
		t.Fatalf("offline enforcement failed, reality users=%v", r)
	}

	// Restart the agent while the leader is still offline: it must restore bob from
	// persisted config and keep alice blocked based on persisted ledger.
	agentCancel()
	agentWG.Wait()
	mock2 := xrayapi.NewMock(false)
	ag2, err := agent.NewWithBackend(cfg, mock2)
	if err != nil {
		t.Fatal(err)
	}
	agentCtx2, agentCancel2 := context.WithCancel(context.Background())
	var agentWG2 sync.WaitGroup
	agentWG2.Add(1)
	go func() { defer agentWG2.Done(); _ = ag2.Run(agentCtx2) }()
	defer func() { agentCancel2(); agentWG2.Wait() }()
	waitFor(t, 4*time.Second, "agent restart restores config offline", func() bool {
		r, _ := mock2.ListUsers(context.Background(), model.RealityInboundTag)
		return len(r) == 1 && r[0] == model.RealityEmail(bobID)
	})

	// Batch update users: quota, expiry and enabled state.
	var batchResp struct {
		Updated int `json:"updated"`
	}
	if code := api.do("POST", "/api/users/batch", map[string]any{
		"ids":         []int64{aliceID, bobID},
		"enabled":     false,
		"quota_bytes": int64(123456789),
		"expires_at":  int64(2000000000),
	}, &batchResp); code != 200 || batchResp.Updated != 2 {
		t.Fatalf("batch update: code=%d resp=%+v", code, batchResp)
	}
	var afterBatch []model.UserView
	if code := api.do("GET", "/api/users", nil, &afterBatch); code != 200 {
		t.Fatalf("list users after batch: %d", code)
	}
	for _, v := range afterBatch {
		if v.ID != aliceID && v.ID != bobID {
			continue
		}
		if v.Enabled || v.QuotaBytes != 123456789 || v.ExpiresAt != 2000000000 {
			t.Fatalf("batch update not applied to user %d: %+v", v.ID, v.User)
		}
	}

	// Disabled/expired users must lose portal sessions and cannot log in.
	if code := uapi.do("GET", "/api/user/me", nil, nil); code != 401 {
		t.Fatalf("disabled user's existing portal session should be invalidated, got %d", code)
	}
	if code := uapi.do("PUT", "/api/user/subscription/ua", map[string]string{"ua_filter": "Go-http-client/1.1"}, nil); code != 401 {
		t.Fatalf("disabled user should not update UA, got %d", code)
	}
	if code := uapi.do("POST", "/api/user/login", map[string]string{"username": "bob", "password": bobResp.InitialPassword}, nil); code != 403 {
		t.Fatalf("disabled user login should be forbidden, got %d", code)
	}
	// Re-enable bob, log in, then expire the account and verify session invalidation.
	if code := api.do("POST", "/api/users/batch", map[string]any{
		"ids": []int64{bobID}, "enabled": true, "expires_at": int64(2000000000),
	}, nil); code != 200 {
		t.Fatalf("re-enable bob: %d", code)
	}
	uapi2 := newAPIClient(t, ts.URL)
	if code := uapi2.do("POST", "/api/user/login", map[string]string{"username": "bob", "password": bobResp.InitialPassword}, nil); code != 200 {
		t.Fatalf("re-enabled bob login: %d", code)
	}
	if code := api.do("POST", "/api/users/batch", map[string]any{
		"ids": []int64{bobID}, "expires_at": int64(time.Now().Unix() - 10),
	}, nil); code != 200 {
		t.Fatalf("expire bob: %d", code)
	}
	if code := uapi2.do("GET", "/api/user/me", nil, nil); code != 401 {
		t.Fatalf("expired user's portal session should be invalidated, got %d", code)
	}
	if code := uapi2.do("POST", "/api/user/login", map[string]string{"username": "bob", "password": bobResp.InitialPassword}, nil); code != 403 {
		t.Fatalf("expired user login should be forbidden, got %d", code)
	}
	if code := api.do("POST", "/api/users/batch", map[string]any{
		"ids": []int64{bobID}, "enabled": true, "expires_at": int64(2000000000),
	}, nil); code != 200 {
		t.Fatalf("restore bob after expiry test: %d", code)
	}

	// Create/update/delete a VLESS+WS lite node through the admin API.
	liteAgent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut && r.URL.Path == "/v1/config" {
			var sc struct {
				Version int64 `json:"version"`
			}
			_ = json.NewDecoder(r.Body).Decode(&sc)
			_ = json.NewEncoder(w).Encode(map[string]any{"applied_version": sc.Version, "updated": true})
			return
		}
		http.NotFound(w, r)
	}))
	defer liteAgent.Close()
	var liteResp struct {
		Node  model.Node `json:"node"`
		Token string     `json:"token"`
	}
	if code := api.do("POST", "/api/nodes", map[string]any{
		"node_type":   "vless_ws",
		"name":        "ws-1",
		"public_host": "ws.example.com",
		"public_port": 443,
		"tls_sni":     "ws.example.com",
		"ws_path":     "/ws",
		"ws_host":     "cdn.example.com",
		"api_url":     liteAgent.URL,
		"api_token":   "ws-node-token-123456",
	}, &liteResp); code != 200 || liteResp.Node.ID == 0 || liteResp.Node.NodeType != "vless_ws" ||
		liteResp.Node.WSPath != "/ws" || liteResp.Node.TLSSNI != "ws.example.com" || liteResp.Node.StaticHash != "" {
		t.Fatalf("create lite node: code=%d resp=%+v", code, liteResp)
	}
	var liteGot model.Node
	if code := api.do("GET", "/api/nodes/"+itoa(liteResp.Node.ID), nil, &liteGot); code != 200 ||
		liteGot.NodeType != "vless_ws" || liteGot.WSHost != "cdn.example.com" {
		t.Fatalf("get lite node: code=%d node=%+v", code, liteGot)
	}
	if code := api.do("PUT", "/api/nodes/"+itoa(liteResp.Node.ID), map[string]any{
		"node_type":   "vless_ws",
		"name":        "ws-1",
		"public_host": "ws.example.com",
		"public_port": 443,
		"tls_sni":     "ws.example.com",
		"ws_path":     "/ws2",
		"ws_host":     "cdn.example.com",
		"api_url":     liteAgent.URL,
		"enabled":     true,
	}, &liteResp); code != 200 || liteResp.Node.WSPath != "/ws2" {
		t.Fatalf("update lite node: code=%d resp=%+v", code, liteResp)
	}
	// Duplicate node name is rejected while the original exists.
	if code := api.do("POST", "/api/nodes", map[string]any{
		"node_type": "vless_ws", "name": "ws-1", "public_host": "ws2.example.com", "public_port": 443,
		"tls_sni": "ws2.example.com", "ws_path": "/ws", "api_url": "https://ws2.example.com/agent",
	}, nil); code != 400 {
		t.Fatalf("duplicate node name should be rejected, got %d", code)
	}
	if code := api.do("DELETE", "/api/nodes/"+itoa(liteResp.Node.ID), nil, nil); code != 200 {
		t.Fatalf("delete lite node: %d", code)
	}
	// After deletion the name can be reused.
	var recreated struct {
		Node  model.Node `json:"node"`
		Token string     `json:"token"`
	}
	if code := api.do("POST", "/api/nodes", map[string]any{
		"node_type": "vless_ws", "name": "ws-1", "public_host": "ws.example.com", "public_port": 443,
		"tls_sni": "ws.example.com", "ws_path": "/ws", "api_url": liteAgent.URL,
	}, &recreated); code != 200 || recreated.Node.Name != "ws-1" {
		t.Fatalf("reuse deleted node name: code=%d resp=%+v", code, recreated)
	}
	if code := api.do("DELETE", "/api/nodes/"+itoa(recreated.Node.ID), nil, nil); code != 200 {
		t.Fatalf("delete recreated lite node: %d", code)
	}

	// Node lifecycle isolation: disabling removes all users, re-enabling
	// restores them, and deleting pushes a revocation config.
	if code := api.do("POST", "/api/users/batch", map[string]any{"ids": []int64{bobID}, "enabled": true}, nil); code != 200 {
		t.Fatalf("re-enable bob before lifecycle test: %d", code)
	}
	pollCtx3, pollCancel3 := context.WithCancel(context.Background())
	defer pollCancel3()
	go srv.RunPoller(pollCtx3)
	setEnabled := func(enabled bool) {
		var resp struct {
			Node model.Node `json:"node"`
		}
		if code := api.do("PUT", "/api/nodes/"+itoa(nodeResp.Node.ID), map[string]any{
			"node_type": "full", "name": "tokyo-1", "public_host": "203.0.113.10", "public_port": 443,
			"reality_sni": "www.microsoft.com", "shadowtls_sni": "www.cloudflare.com", "enabled": enabled,
		}, &resp); code != 200 {
			t.Fatalf("set node enabled=%v: %d", enabled, code)
		}
	}
	setEnabled(false)
	waitFor(t, 4*time.Second, "disabled node removes all users", func() bool {
		r, _ := mock2.ListUsers(context.Background(), model.RealityInboundTag)
		return len(r) == 0
	})
	setEnabled(true)
	waitFor(t, 4*time.Second, "re-enabled node restores users", func() bool {
		r, _ := mock2.ListUsers(context.Background(), model.RealityInboundTag)
		return len(r) == 1 && r[0] == model.RealityEmail(bobID)
	})
	var delResp struct {
		OK      bool   `json:"ok"`
		Deleted bool   `json:"deleted"`
		Revoked bool   `json:"revoked"`
		Message string `json:"message"`
	}
	if code := api.do("DELETE", "/api/nodes/"+itoa(nodeResp.Node.ID), nil, &delResp); code != 200 || !delResp.Revoked || !delResp.Deleted {
		t.Fatalf("delete node revocation: code=%d resp=%+v", code, delResp)
	}
	waitFor(t, 4*time.Second, "deleted node removes all users", func() bool {
		r, _ := mock2.ListUsers(context.Background(), model.RealityInboundTag)
		return len(r) == 0
	})
}

func itoa(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}
