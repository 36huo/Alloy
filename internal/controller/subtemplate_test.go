package controller

import (
	"net/url"
	"strings"
	"testing"

	"alloy/internal/model"
)

func TestTemplateProxyNamesSorted(t *testing.T) {
	nodes := []model.Node{
		{ID: 1, Name: "z-us", PublicHost: "203.0.113.1", PublicPort: 443, RealitySNI: "a.example.com", RealityPublicKey: "pk1", RealityShortID: "01", ProviderCountMode: "both"},
		{ID: 2, Name: "a-jp", PublicHost: "203.0.113.2", PublicPort: 443, RealitySNI: "b.example.com", RealityPublicKey: "pk2", RealityShortID: "02", ProviderCountMode: "both"},
		{ID: 3, Name: "m-hk", PublicHost: "203.0.113.3", PublicPort: 443, RealitySNI: "c.example.com", RealityPublicKey: "pk3", RealityShortID: "03", ProviderCountMode: "both"},
	}
	u := &model.User{ID: 1, UUID: "00000000-0000-0000-0000-000000000001"}

	clash, err := renderClashTemplate("proxies:\n{{PROXIES}}\ngroups:\n  proxies: [{{PROXY_NAMES}}]\n", nodes, u)
	if err != nil {
		t.Fatal(err)
	}
	wantClash := `"vless@a-jp[2x]", "vless@m-hk[2x]", "vless@z-us[2x]"`
	if !strings.Contains(string(clash), wantClash) {
		t.Fatalf("clash proxy names not sorted:\n%s", clash)
	}

	surge := renderSurgeTemplate("[Proxy]\n{{PROXY_LINES}}\n[Proxy Group]\ng = select,{{PROXY_NAMES}}\n", nodes, u, "http://example.invalid/sub")
	wantSurge := "vless@a-jp[2x],vless@m-hk[2x],vless@z-us[2x]"
	if !strings.Contains(string(surge), wantSurge) {
		t.Fatalf("surge proxy names not sorted:\n%s", surge)
	}
}

func TestVlessLinksSortedByProxyName(t *testing.T) {
	nodes := []model.Node{
		{ID: 1, Name: "z-us", PublicHost: "203.0.113.1", PublicPort: 443, RealitySNI: "a.example.com", RealityPublicKey: "pk1", RealityShortID: "01", ProviderCountMode: "both"},
		{ID: 2, Name: "a-jp", PublicHost: "203.0.113.2", PublicPort: 443, RealitySNI: "b.example.com", RealityPublicKey: "pk2", RealityShortID: "02", ProviderCountMode: "both"},
		{ID: 3, Name: "m-hk", PublicHost: "203.0.113.3", PublicPort: 443, RealitySNI: "c.example.com", RealityPublicKey: "pk3", RealityShortID: "03", ProviderCountMode: "both"},
	}
	u := &model.User{ID: 1, UUID: "00000000-0000-0000-0000-000000000001"}
	links := vlessLinks(nodes, u)
	want := []string{"vless@a-jp[2x]", "vless@m-hk[2x]", "vless@z-us[2x]"}
	if len(links) != len(want) {
		t.Fatalf("unexpected link count: %d", len(links))
	}
	for i, w := range want {
		parsed, err := url.Parse(links[i])
		if err != nil {
			t.Fatal(err)
		}
		got, err := url.QueryUnescape(parsed.Fragment)
		if err != nil {
			t.Fatal(err)
		}
		if got != w {
			t.Fatalf("link %d fragment = %q, want %q", i, got, w)
		}
	}
}

func TestSubProxyNamesStatusEmoji(t *testing.T) {
	nodes := []model.Node{
		{ID: 1, Name: "us-1", ProviderCountMode: "both", SubStatusEmoji: "✅"},
		{ID: 2, Name: "jp-1", ProviderCountMode: "tx", SubStatusEmoji: "⛔"},
	}
	names := subProxyNames(nodes)
	if len(names) != 2 || names[0] != "vless@us-1[2x] ✅" || names[1] != "vless@jp-1[1x] ⛔" {
		t.Fatalf("unexpected proxy names: %#v", names)
	}
}

func TestVlessLinkFragmentSpaces(t *testing.T) {
	n := &model.Node{ID: 1, Name: "us-1", PublicHost: "203.0.113.1", PublicPort: 443, RealitySNI: "a.example.com", RealityPublicKey: "pk1", RealityShortID: "01", ProviderCountMode: "both", SubStatusEmoji: "✅"}
	u := &model.User{ID: 1, UUID: "00000000-0000-0000-0000-000000000001"}
	link := vlessLink(n, "vless@us-1[2x] ✅", u)
	if strings.Contains(link, "+%E2%9C%85") || !strings.Contains(link, "%20%E2%9C%85") {
		t.Fatalf("space before emoji should be percent-encoded, got %s", link)
	}
}

func TestVLESSWSSubscriptionFormats(t *testing.T) {
	n := model.Node{
		ID: 5, NodeType: "vless_ws", Name: "ws-node", PublicHost: "ws.example.com", PublicPort: 443,
		TLSSNI: "ws.example.com", WSPath: "/ws", WSHost: "cdn.example.com",
		ProviderCountMode: "both", Enabled: true, SubStatusEmoji: "✅",
	}
	u := &model.User{ID: 1, UUID: "00000000-0000-0000-0000-000000000001"}

	link := vlessLink(&n, "vless@ws-node[2x] ✅", u)
	for _, want := range []string{"type=ws", "security=tls", "sni=ws.example.com", "path=%2Fws", "host=cdn.example.com", "fp=chrome"} {
		if !strings.Contains(link, want) {
			t.Fatalf("ws link missing %q: %s", want, link)
		}
	}
	if strings.Contains(link, "reality") || strings.Contains(link, "flow=") {
		t.Fatalf("ws link should not contain reality/flow: %s", link)
	}

	p := makeClashProxy(&n, u, "vless@ws-node[2x] ✅")
	if p.Network != "ws" || p.Flow != "" || p.RealityOpts != nil || p.WSOpts == nil || p.WSOpts.Path != "/ws" || p.WSOpts.Headers["Host"] != "cdn.example.com" {
		t.Fatalf("unexpected clash ws proxy: %+v", p)
	}

	line := surgeProxyLine(&n, "vless@ws-node[2x] ✅", u)
	for _, want := range []string{"tls=true", "sni=ws.example.com", "ws=true", "ws-path=/ws", "ws-headers=Host:cdn.example.com"} {
		if !strings.Contains(line, want) {
			t.Fatalf("surge ws line missing %q: %s", want, line)
		}
	}

	sb := buildSingboxConfig(u, []model.Node{n})
	outbounds := sb["outbounds"].([]any)
	found := false
	for _, raw := range outbounds {
		ob, _ := raw.(map[string]any)
		if ob["type"] == "vless" {
			found = true
			if _, hasFlow := ob["flow"]; hasFlow {
				t.Fatalf("sing-box ws outbound should not set flow: %+v", ob)
			}
			tr, _ := ob["transport"].(map[string]any)
			if tr["type"] != "ws" || tr["path"] != "/ws" {
				t.Fatalf("unexpected sing-box transport: %+v", tr)
			}
			headers, _ := tr["headers"].(map[string]any)
			if headers["Host"] != "cdn.example.com" {
				t.Fatalf("unexpected sing-box ws headers: %+v", headers)
			}
		}
	}
	if !found {
		t.Fatal("sing-box ws outbound missing")
	}
}
