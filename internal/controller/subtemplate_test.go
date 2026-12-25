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
