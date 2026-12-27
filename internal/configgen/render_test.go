package configgen

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"alloy/internal/model"
)

func testNode() *model.Node {
	return &model.Node{
		ID: 1, Name: "tokyo-1", PublicHost: "203.0.113.10", PublicPort: 443,
		RealitySNI: "www.microsoft.com", RealityTarget: "www.microsoft.com:443",
		RealityPrivateKey: "cHJpdmF0ZS1rZXktdGVzdC0xMjM0NTY3ODkwMTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTI",
		RealityPublicKey:  "cHVibGljLWtleS10ZXN0LTEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTI",
		RealityShortID:    "0123456789abcdef",
		ShadowTLSSNI:      "www.cloudflare.com", ShadowTLSTarget: "www.cloudflare.com:443",
		ShadowTLSPassword: "super-secret-password",
		ShadowTLSPort:     10444, XrayRealityPort: 10443, XraySSPort: 10001, XrayAPIPort: 10085,
		SSMethod: model.SSMethod, SSServerPSK: base64.StdEncoding.EncodeToString(make([]byte, 16)),
		Enabled: true,
	}
}

func TestRenderStatic(t *testing.T) {
	n := testNode()
	files, hash, err := RenderStatic(n)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 4 || hash == "" {
		t.Fatalf("unexpected files/hash: %d %q", len(files), hash)
	}
	var cfg map[string]any
	if err := json.Unmarshal([]byte(files[0].Content), &cfg); err != nil {
		t.Fatalf("xray json: %v", err)
	}
	if !strings.Contains(files[0].Content, "bootstrap@alloy") {
		t.Fatal("xray config lost bootstrap client")
	}
	if !strings.Contains(files[0].Content, "HandlerService") || !strings.Contains(files[0].Content, "StatsService") {
		t.Fatal("xray config missing api services")
	}
	for _, want := range []string{"domain:huggingface.co", "domain:hf.co", "geosite:cn", "geoip:cn", `"outboundTag": "block"`} {
		if !strings.Contains(files[0].Content, want) {
			t.Fatalf("xray config missing routing content %q", want)
		}
	}
	if !strings.Contains(files[1].Content, "backend alloy_reality") || !strings.Contains(files[1].Content, "backend alloy_shadowtls") ||
		!strings.Contains(files[1].Content, "backend alloy_unmatched") {
		t.Fatalf("haproxy config missing dynamic backends:\n%s", files[1].Content)
	}
	if strings.Contains(files[1].Content, "frontend alloy_in") || strings.Contains(files[1].Content, "alloy_control") {
		t.Fatalf("controller haproxy config must not own the static frontend/control route:\n%s", files[1].Content)
	}
	if !strings.Contains(files[3].Content, "www.microsoft.com alloy_reality\n") ||
		!strings.Contains(files[3].Content, "www.cloudflare.com alloy_shadowtls\n") {
		t.Fatalf("haproxy sni map missing routes:\n%s", files[3].Content)
	}
	if strings.Contains(files[1].Content, "alloy_fallback") || strings.Contains(files[1].Content, "default_backend") {
		t.Fatalf("haproxy config should reject unknown SNI without fallback:\n%s", files[1].Content)
	}
	if !strings.Contains(files[2].Content, "--v3\n--strict\nserver") || !strings.Contains(files[2].Content, "--tls\nwww.cloudflare.com:443") {
		t.Fatalf("shadowtls args unexpected:\n%s", files[2].Content)
	}
	// Deterministic
	files2, hash2, _ := RenderStatic(n)
	if hash != hash2 || files2[0].Content != files[0].Content {
		t.Fatal("render is not deterministic")
	}
}

func TestRenderValidation(t *testing.T) {
	n := testNode()
	n.ShadowTLSSNI = "WWW.MICROSOFT.COM"
	if err := ValidateNode(n); err == nil {
		t.Fatal("expected error for identical sni")
	}
	n = testNode()
	n.ShadowTLSTarget = "1.1.1.1:443"
	args, err := RenderShadowTLSArgs(n)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(args), "www.cloudflare.com:1.1.1.1:443") {
		t.Fatalf("expected sni:host:port, got %s", args)
	}
	n = testNode()
	n.SSServerPSK = base64.StdEncoding.EncodeToString(make([]byte, 15))
	if err := ValidateNode(n); err == nil {
		t.Fatal("expected error for short psk")
	}
}

func TestHaproxyConfigSyntax(t *testing.T) {
	haproxyBin := os.Getenv("HAPROXY_BIN")
	if haproxyBin == "" {
		t.Skip("HAPROXY_BIN not set")
	}
	n := testNode()
	n.PublicPort = 18443
	cfg, err := RenderHaproxy(n)
	if err != nil {
		t.Fatal(err)
	}
	cfg = append(cfg, []byte("\nfrontend test_in\n    bind 127.0.0.1:18443\n    mode tcp\n    default_backend alloy_unmatched\n")...)
	dir := t.TempDir()
	path := filepath.Join(dir, "haproxy.cfg")
	if err := os.WriteFile(path, cfg, 0644); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(haproxyBin, "-c", "-f", path).CombinedOutput()
	if err != nil {
		t.Fatalf("haproxy -c failed: %v\n%s\nconfig:\n%s", err, out, cfg)
	}
}

func TestRenderHaproxyExtraSNI(t *testing.T) {
	n := testNode()
	n.ExtraSNIRoutes = []model.SNIRoute{{SNI: "extra.example.com", Target: "127.0.0.1:8443"}}
	h, err := RenderHaproxy(n)
	if err != nil {
		t.Fatal(err)
	}
	txt := string(h)
	m, err := RenderHaproxyMap(n)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(m), "extra.example.com alloy_sni_0\n") ||
		!strings.Contains(txt, "backend alloy_sni_0\n    mode tcp\n    server target 127.0.0.1:8443") {
		t.Fatalf("extra sni route/backend missing:\nmap:\n%s\nconfig:\n%s", m, txt)
	}
	// conflicts with reality/sni or duplicate extra routes must be rejected.
	n.ExtraSNIRoutes = []model.SNIRoute{{SNI: "WWW.CLOUDFLARE.COM", Target: "127.0.0.1:8443"}}
	if err := ValidateNode(n); err == nil {
		t.Fatal("expected conflict error for shadowtls sni")
	}
	n = testNode()
	n.ExtraSNIRoutes = []model.SNIRoute{
		{SNI: "extra.example.com", Target: "127.0.0.1:8443"},
		{SNI: "EXTRA.example.com", Target: "127.0.0.1:8444"},
	}
	if err := ValidateNode(n); err == nil {
		t.Fatal("expected duplicate extra sni error")
	}
	n = testNode()
	n.ExtraSNIRoutes = []model.SNIRoute{{SNI: "extra.example.com", Target: "bad target"}}
	if err := ValidateNode(n); err == nil {
		t.Fatal("expected invalid target error")
	}
}

func TestRenderHaproxyControlSNI(t *testing.T) {
	n := testNode()
	n.APIURL = "https://203.0.113.10.nip.io"
	h, err := RenderHaproxy(n)
	if err != nil {
		t.Fatal(err)
	}
	txt := string(h)
	if strings.Contains(txt, "alloy_control") || strings.Contains(txt, "frontend ") {
		t.Fatalf("controller haproxy config must not own the static control frontend/route:\n%s", txt)
	}
	if ControlSNIForAPIURL("http://203.0.113.10:8848") != "" {
		t.Fatal("http API URL must not produce a control SNI route")
	}
	if ControlSNIForAPIURL("https://203.0.113.10") != "" {
		t.Fatal("IP-only API URL must not produce a control SNI route")
	}
	// Control domain must not collide with data-plane SNI routes.
	n = testNode()
	n.APIURL = "https://www.microsoft.com"
	if err := ValidateNode(n); err == nil {
		t.Fatal("expected control/reality sni conflict")
	}
	n = testNode()
	n.APIURL = "https://www.cloudflare.com"
	if err := ValidateNode(n); err == nil {
		t.Fatal("expected control/shadowtls sni conflict")
	}
	n = testNode()
	n.APIURL = "https://extra.example.com"
	n.ExtraSNIRoutes = []model.SNIRoute{{SNI: "EXTRA.EXAMPLE.COM", Target: "127.0.0.1:8443"}}
	if err := ValidateNode(n); err == nil {
		t.Fatal("expected control/extra sni conflict")
	}
}

func TestRenderXrayCustomRules(t *testing.T) {
	n := testNode()
	n.XrayCustomRules = []map[string]any{
		{"type": "field", "domain": []any{"domain:custom.example.com"}, "outboundTag": "block"},
		{"type": "field", "ip": []any{"203.0.113.0/24"}, "outboundTag": "direct"},
	}
	b, err := RenderXray(n)
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Routing struct {
			Rules []map[string]any `json:"rules"`
		} `json:"routing"`
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		t.Fatal(err)
	}
	if len(cfg.Routing.Rules) < 6 {
		t.Fatalf("expected custom rules included, got %d rules", len(cfg.Routing.Rules))
	}
	if cfg.Routing.Rules[0]["outboundTag"] != "api" || cfg.Routing.Rules[1]["outboundTag"] != "block" || cfg.Routing.Rules[2]["outboundTag"] != "direct" {
		t.Fatalf("unexpected rule order: %+v", cfg.Routing.Rules[:3])
	}
	// invalid rules
	badCases := [][]map[string]any{
		{{"domain": []any{"domain:x.com"}, "outboundTag": "proxy"}},
		{{"ip": []any{"1.2.3.4/32"}}},
		{{"domain": []any{"domain:x.com"}, "outboundTag": "block", "unknownField": 1}},
		{{"type": "field", "domain": "domain:x.com", "outboundTag": "block"}},
		{{"type": "other", "domain": []any{"domain:x.com"}, "outboundTag": "block"}},
	}
	for i, rules := range badCases {
		n2 := testNode()
		n2.XrayCustomRules = rules
		if err := ValidateNode(n2); err == nil {
			t.Fatalf("bad case %d should be rejected", i)
		}
	}
}

func TestValidateNodeVLESSWS(t *testing.T) {
	n := &model.Node{
		NodeType: "vless_ws", Name: "ws-1", PublicHost: "ws.example.com", PublicPort: 443,
		TLSSNI: "ws.example.com", WSPath: "/ws", WSHost: "cdn.example.com", Enabled: true,
	}
	if err := ValidateNode(n); err != nil {
		t.Fatalf("valid vless_ws node rejected: %v", err)
	}
	files, hash, err := RenderStatic(n)
	if err != nil || len(files) != 0 || hash != "" {
		t.Fatalf("vless_ws node should not render static files: files=%d hash=%q err=%v", len(files), hash, err)
	}
	bad := *n
	bad.WSPath = "ws"
	if err := ValidateNode(&bad); err == nil {
		t.Fatal("expected error for ws_path without leading slash")
	}
	bad = *n
	bad.TLSSNI = "bad sni"
	if err := ValidateNode(&bad); err == nil {
		t.Fatal("expected error for invalid tls_sni")
	}
}
