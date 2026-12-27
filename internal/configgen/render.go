package configgen

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"

	"alloy/internal/model"
)

const (
	XrayConfigPath    = "/usr/local/etc/xray/config.json"
	HaproxyConfigPath = "/etc/haproxy/haproxy.cfg"
	HaproxyMapPath    = "/etc/haproxy/alloy-routes.map"
	ShadowTLSArgsPath = "/etc/alloy/shadowtls.args"

	// ControlSNIListPath and ControlFrontendPath are installed and maintained
	// only by the node install script. The static frontend dispatches control
	// SNI to alloy_control and all data-plane SNI routes through HaproxyMapPath;
	// the controller-managed haproxy.cfg only contains backends.
	ControlSNIListPath  = "/etc/haproxy/alloy-control-sni.list"
	ControlFrontendPath = "/etc/haproxy/conf.d/alloy-control.cfg"
	ControlTLSBackend   = "127.0.0.1:8443"
)

// ControlSNIForAPIURL returns the control hostname used to validate conflicts
// with data-plane SNI routes. It only applies to HTTPS controller API URLs with
// a DNS name (IP-only URLs cannot be matched via SNI).
func ControlSNIForAPIURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || !strings.EqualFold(u.Scheme, "https") {
		return ""
	}
	host := strings.ToLower(u.Hostname())
	if host == "" || net.ParseIP(host) != nil {
		return ""
	}
	return host
}

var (
	sniRe      = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$`)
	shortIDRe  = regexp.MustCompile(`^[0-9a-fA-F]{2,16}$`)
	secretRe   = regexp.MustCompile(`^[A-Za-z0-9._~+/=-]{8,128}$`)
	base64Re   = regexp.MustCompile(`^[A-Za-z0-9+/]+=*$`)
	hostPortRe = regexp.MustCompile(`^[A-Za-z0-9.:\[\]-]+$`)
)

func ValidateNode(n *model.Node) error {
	if strings.TrimSpace(n.Name) == "" {
		return errors.New("name is required")
	}
	if strings.TrimSpace(n.PublicHost) == "" {
		return errors.New("public_host is required")
	}
	if n.PublicPort < 1 || n.PublicPort > 65535 {
		return errors.New("public_port out of range")
	}
	if n.IsVLESSWS() {
		sni := strings.TrimSpace(n.TLSSNI)
		if sni == "" {
			sni = strings.TrimSpace(n.PublicHost)
		}
		if !sniRe.MatchString(strings.ToLower(sni)) {
			return errors.New("invalid tls_sni")
		}
		wsPath := strings.TrimSpace(n.WSPath)
		if wsPath == "" {
			wsPath = "/"
		}
		if !strings.HasPrefix(wsPath, "/") || strings.ContainsAny(wsPath, " \t\r\n") {
			return errors.New("ws_path must start with / and contain no whitespace")
		}
		if host := strings.TrimSpace(n.WSHost); host != "" && !sniRe.MatchString(strings.ToLower(host)) {
			return errors.New("invalid ws_host")
		}
		if n.ResetDay < 0 || n.ResetDay > 31 {
			return errors.New("reset_day must be 0..31")
		}
		if n.UserBillingFactor < 0 || n.UserBillingFactor > 1000 {
			return errors.New("user_billing_factor must be 0..1000 (percent, 0 = auto)")
		}
		return nil
	}
	if !sniRe.MatchString(n.RealitySNI) {
		return errors.New("invalid reality_sni")
	}
	if !sniRe.MatchString(n.ShadowTLSSNI) {
		return errors.New("invalid shadowtls_sni")
	}
	if strings.EqualFold(n.RealitySNI, n.ShadowTLSSNI) {
		return errors.New("reality_sni and shadowtls_sni must be different (HAProxy routes by SNI)")
	}
	if err := validateHostPort(n.RealityTarget); err != nil {
		return fmt.Errorf("reality_target: %w", err)
	}
	if err := validateHostPort(n.ShadowTLSTarget); err != nil {
		return fmt.Errorf("shadowtls_target: %w", err)
	}
	if n.FallbackTarget != "" {
		if !hostPortRe.MatchString(n.FallbackTarget) {
			return errors.New("invalid fallback_target")
		}
	}
	seenSNI := map[string]bool{
		strings.ToLower(n.RealitySNI):   true,
		strings.ToLower(n.ShadowTLSSNI): true,
	}
	controlSNI := ControlSNIForAPIURL(n.APIURL)
	if controlSNI != "" {
		if !sniRe.MatchString(controlSNI) {
			return fmt.Errorf("api_url host %q is not a valid control domain", controlSNI)
		}
		if seenSNI[controlSNI] {
			return fmt.Errorf("api_url host %q conflicts with reality/shadowtls SNI", controlSNI)
		}
		seenSNI[controlSNI] = true
	}
	for i, r := range n.ExtraSNIRoutes {
		sni := strings.TrimSpace(r.SNI)
		if !sniRe.MatchString(sni) {
			return fmt.Errorf("extra_sni_routes[%d]: invalid sni", i)
		}
		if seenSNI[strings.ToLower(sni)] {
			return fmt.Errorf("extra_sni_routes[%d]: sni %q conflicts with existing route", i, sni)
		}
		seenSNI[strings.ToLower(sni)] = true
		if err := validateHostPort(strings.TrimSpace(r.Target)); err != nil {
			return fmt.Errorf("extra_sni_routes[%d] target: %w", i, err)
		}
	}
	if err := validateXrayCustomRules(n.XrayCustomRules); err != nil {
		return err
	}
	ports := map[string]int{
		"shadowtls_port":    n.ShadowTLSPort,
		"xray_reality_port": n.XrayRealityPort,
		"xray_ss_port":      n.XraySSPort,
		"xray_api_port":     n.XrayAPIPort,
	}
	seen := map[int]string{}
	for k, p := range ports {
		if p < 1 || p > 65535 {
			return fmt.Errorf("%s out of range", k)
		}
		if p == n.PublicPort {
			return fmt.Errorf("%s conflicts with public_port", k)
		}
		if prev, ok := seen[p]; ok {
			return fmt.Errorf("%s conflicts with %s", k, prev)
		}
		seen[p] = k
	}
	if n.RealityPrivateKey == "" || n.RealityPublicKey == "" {
		return errors.New("reality keys are required")
	}
	if !shortIDRe.MatchString(n.RealityShortID) {
		return errors.New("invalid reality_short_id")
	}
	if n.SSMethod != model.SSMethod {
		return fmt.Errorf("unsupported ss_method %q (only %s)", n.SSMethod, model.SSMethod)
	}
	if !secretRe.MatchString(n.ShadowTLSPassword) {
		return errors.New("invalid shadowtls_password characters")
	}
	key, err := base64.StdEncoding.DecodeString(n.SSServerPSK)
	if err != nil || len(key) != model.SSKeyBytes {
		return errors.New("ss_server_psk must be base64 of 16 bytes")
	}
	if n.ResetDay < 0 || n.ResetDay > 31 {
		return errors.New("reset_day must be 0..31")
	}
	if n.UserBillingFactor < 0 || n.UserBillingFactor > 1000 {
		return errors.New("user_billing_factor must be 0..1000 (percent, 0 = auto)")
	}
	return nil
}

func validateXrayCustomRules(rules []map[string]any) error {
	if len(rules) > 200 {
		return errors.New("xray_custom_rules: too many rules (max 200)")
	}
	allowed := map[string]bool{
		"type": true, "domain": true, "ip": true, "port": true, "sourcePort": true,
		"network": true, "protocol": true, "inboundTag": true, "outboundTag": true,
		"user": true, "domainMatcher": true,
	}
	for i, r := range rules {
		if r == nil {
			return fmt.Errorf("xray_custom_rules[%d]: rule must be an object", i)
		}
		for k := range r {
			if !allowed[k] {
				return fmt.Errorf("xray_custom_rules[%d]: unsupported field %q", i, k)
			}
		}
		if v, ok := r["type"]; ok {
			str, ok := v.(string)
			if !ok || str != "field" {
				return fmt.Errorf("xray_custom_rules[%d]: type must be \"field\"", i)
			}
		}
		out, ok := r["outboundTag"].(string)
		if !ok || (out != "direct" && out != "block") {
			return fmt.Errorf("xray_custom_rules[%d]: outboundTag must be \"direct\" or \"block\"", i)
		}
		hasMatcher := false
		for _, k := range []string{"domain", "ip", "port", "sourcePort", "network", "protocol", "inboundTag", "user"} {
			if _, ok := r[k]; ok {
				hasMatcher = true
			}
		}
		if !hasMatcher {
			return fmt.Errorf("xray_custom_rules[%d]: rule needs at least one matcher field", i)
		}
		for _, k := range []string{"domain", "ip", "inboundTag", "user"} {
			if v, ok := r[k]; ok {
				if err := checkStringList(v); err != nil {
					return fmt.Errorf("xray_custom_rules[%d].%s: %w", i, k, err)
				}
			}
		}
		for _, k := range []string{"port", "sourcePort", "network", "protocol"} {
			if v, ok := r[k]; ok {
				if err := checkStringNumberOrList(v); err != nil {
					return fmt.Errorf("xray_custom_rules[%d].%s: %w", i, k, err)
				}
			}
		}
		if v, ok := r["domainMatcher"]; ok {
			str, ok := v.(string)
			if !ok || (str != "linear" && str != "mph" && str != "hybrid") {
				return fmt.Errorf("xray_custom_rules[%d]: domainMatcher must be linear/mph/hybrid", i)
			}
		}
	}
	return nil
}

func checkStringList(v any) error {
	switch x := v.(type) {
	case []string:
		if len(x) == 0 {
			return errors.New("must not be empty")
		}
		for _, s := range x {
			if strings.TrimSpace(s) == "" {
				return errors.New("items must be non-empty strings")
			}
		}
		return nil
	case []any:
		if len(x) == 0 {
			return errors.New("must not be empty")
		}
		for _, it := range x {
			s, ok := it.(string)
			if !ok || strings.TrimSpace(s) == "" {
				return errors.New("items must be non-empty strings")
			}
		}
		return nil
	default:
		return errors.New("must be an array of strings")
	}
}

func checkStringNumberOrList(v any) error {
	switch x := v.(type) {
	case string:
		if strings.TrimSpace(x) == "" {
			return errors.New("must not be empty")
		}
		return nil
	case float64:
		return nil
	case []string:
		return checkStringList(x)
	case []any:
		if len(x) == 0 {
			return errors.New("must not be empty")
		}
		for _, it := range x {
			switch it.(type) {
			case string, float64:
			default:
				return errors.New("items must be strings or numbers")
			}
		}
		return nil
	default:
		return errors.New("must be a string, number or array")
	}
}

func validateHostPort(v string) error {
	host, port, err := net.SplitHostPort(v)
	if err != nil {
		return err
	}
	if host == "" {
		return errors.New("missing host")
	}
	if !hostPortRe.MatchString(host) {
		return errors.New("invalid host")
	}
	if port == "" {
		return errors.New("missing port")
	}
	return nil
}

// BootstrapPSK is a deterministic dummy SS2022 user key. Xray needs at least one
// client at startup to build a multi-user Shadowsocks inbound; the agent removes
// it during the first reconcile.
func BootstrapPSK(n *model.Node) string {
	sum := sha256.Sum256([]byte(n.SSServerPSK + "|bootstrap@alloy"))
	return base64.StdEncoding.EncodeToString(sum[:model.SSKeyBytes])
}

type xrayConfig struct {
	Log       map[string]any `json:"log"`
	API       map[string]any `json:"api"`
	Stats     struct{}       `json:"stats"`
	Policy    map[string]any `json:"policy"`
	Inbounds  []any          `json:"inbounds"`
	Outbounds []any          `json:"outbounds"`
	Routing   map[string]any `json:"routing"`
}

var privateCIDRs = []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.168.0.0/16", "198.18.0.0/15", "::1/128", "fc00::/7", "fe80::/10"}

func xrayDomainRules(domains []string) []string {
	out := make([]string, 0, len(domains))
	for _, d := range domains {
		out = append(out, "domain:"+d)
	}
	return out
}

func buildXrayRoutingRules(n *model.Node) []any {
	rules := []any{
		map[string]any{"type": "field", "inboundTag": []string{"api"}, "outboundTag": "api"},
	}
	for _, r := range n.XrayCustomRules {
		rules = append(rules, r)
	}
	rules = append(rules,
		map[string]any{
			"type":        "field",
			"domain":      xrayDomainRules(model.HuggingFaceDomains),
			"outboundTag": "block",
		},
		map[string]any{
			"type":        "field",
			"domain":      []string{"geosite:cn"},
			"outboundTag": "block",
		},
		map[string]any{
			"type":        "field",
			"ip":          append([]string{"geoip:cn"}, privateCIDRs...),
			"outboundTag": "block",
		},
	)
	return rules
}

func RenderXray(n *model.Node) ([]byte, error) {
	if err := ValidateNode(n); err != nil {
		return nil, err
	}
	if n.IsVLESSWS() {
		return nil, errors.New("vless_ws nodes do not use generated Xray config")
	}
	cfg := xrayConfig{
		Log: map[string]any{"loglevel": "warning"},
		API: map[string]any{"tag": "api", "services": []string{"HandlerService", "StatsService"}},
		Policy: map[string]any{
			"levels": map[string]any{
				"0": map[string]any{"statsUserUplink": true, "statsUserDownlink": true},
			},
		},
		Inbounds: []any{
			map[string]any{
				"tag":      "api",
				"listen":   "127.0.0.1",
				"port":     n.XrayAPIPort,
				"protocol": "dokodemo-door",
				"settings": map[string]any{"address": "127.0.0.1"},
			},
			map[string]any{
				"tag":      model.RealityInboundTag,
				"listen":   "127.0.0.1",
				"port":     n.XrayRealityPort,
				"protocol": "vless",
				"settings": map[string]any{"clients": []any{}, "decryption": "none"},
				"streamSettings": map[string]any{
					"network":  "tcp",
					"security": "reality",
					"realitySettings": map[string]any{
						"show":        false,
						"target":      n.RealityTarget,
						"xver":        0,
						"serverNames": []string{n.RealitySNI},
						"privateKey":  n.RealityPrivateKey,
						"shortIds":    []string{n.RealityShortID},
					},
				},
			},
			map[string]any{
				"tag":      model.SSInboundTag,
				"listen":   "127.0.0.1",
				"port":     n.XraySSPort,
				"protocol": "shadowsocks",
				"settings": map[string]any{
					"method":   n.SSMethod,
					"password": n.SSServerPSK,
					"network":  "tcp",
					"clients": []any{
						map[string]any{
							"email":    model.BootstrapEmail,
							"password": BootstrapPSK(n),
						},
					},
				},
			},
		},
		Outbounds: []any{
			map[string]any{"tag": "direct", "protocol": "freedom", "settings": map[string]any{}},
			map[string]any{"tag": "block", "protocol": "blackhole", "settings": map[string]any{}},
		},
		Routing: map[string]any{
			"rules": buildXrayRoutingRules(n),
		},
	}
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

func RenderHaproxy(n *model.Node) ([]byte, error) {
	if err := ValidateNode(n); err != nil {
		return nil, err
	}
	if n.IsVLESSWS() {
		return nil, errors.New("vless_ws nodes do not use HAProxy")
	}
	var b strings.Builder
	fmt.Fprintf(&b, "global\n    maxconn 4096\n\n")
	fmt.Fprintf(&b, "defaults\n    mode tcp\n    timeout connect 5s\n    timeout client 60s\n    timeout server 60s\n    timeout tunnel 1h\n\n")
	fmt.Fprintf(&b, "backend alloy_reality\n    mode tcp\n    server xray 127.0.0.1:%d\n\n", n.XrayRealityPort)
	fmt.Fprintf(&b, "backend alloy_shadowtls\n    mode tcp\n    server shadowtls 127.0.0.1:%d\n\n", n.ShadowTLSPort)
	b.WriteString("backend alloy_unmatched\n    mode tcp\n")
	if len(n.ExtraSNIRoutes) > 0 {
		b.WriteString("\n")
	}
	for i, r := range n.ExtraSNIRoutes {
		fmt.Fprintf(&b, "backend alloy_sni_%d\n    mode tcp\n    server target %s\n", i, strings.TrimSpace(r.Target))
		if i < len(n.ExtraSNIRoutes)-1 {
			b.WriteString("\n")
		}
	}
	return []byte(b.String()), nil
}

// RenderHaproxyMap renders the SNI -> backend map consumed by the static
// frontend in /etc/haproxy/conf.d/alloy-control.cfg.
func RenderHaproxyMap(n *model.Node) ([]byte, error) {
	if err := ValidateNode(n); err != nil {
		return nil, err
	}
	if n.IsVLESSWS() {
		return nil, errors.New("vless_ws nodes do not use HAProxy")
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s alloy_reality\n", strings.ToLower(n.RealitySNI))
	fmt.Fprintf(&b, "%s alloy_shadowtls\n", strings.ToLower(n.ShadowTLSSNI))
	for i, r := range n.ExtraSNIRoutes {
		fmt.Fprintf(&b, "%s alloy_sni_%d\n", strings.ToLower(strings.TrimSpace(r.SNI)), i)
	}
	return []byte(b.String()), nil
}

// shadowTLSArg formats the --tls argument of shadow-tls: "sni:port" when the
// target host equals the SNI, otherwise "sni:host:port".
func shadowTLSArg(sni, target string) (string, error) {
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		return "", err
	}
	if strings.EqualFold(host, sni) {
		return sni + ":" + port, nil
	}
	return sni + ":" + host + ":" + port, nil
}

func RenderShadowTLSArgs(n *model.Node) ([]byte, error) {
	if err := ValidateNode(n); err != nil {
		return nil, err
	}
	if n.IsVLESSWS() {
		return nil, errors.New("vless_ws nodes do not use ShadowTLS")
	}
	tlsArg, err := shadowTLSArg(n.ShadowTLSSNI, n.ShadowTLSTarget)
	if err != nil {
		return nil, err
	}
	// One argument per line. The systemd unit starts shadow-tls with these args.
	args := []string{
		"--v3",
		"--strict",
		"server",
		"--listen", fmt.Sprintf("127.0.0.1:%d", n.ShadowTLSPort),
		"--server", fmt.Sprintf("127.0.0.1:%d", n.XraySSPort),
		"--tls", tlsArg,
		"--password", n.ShadowTLSPassword,
	}
	return []byte(strings.Join(args, "\n") + "\n"), nil
}

// RenderStatic returns all static files for a node and their combined hash.
func RenderStatic(n *model.Node) ([]model.StaticFile, string, error) {
	if err := ValidateNode(n); err != nil {
		return nil, "", err
	}
	if n.IsVLESSWS() {
		return []model.StaticFile{}, "", nil
	}
	xrayCfg, err := RenderXray(n)
	if err != nil {
		return nil, "", err
	}
	hapCfg, err := RenderHaproxy(n)
	if err != nil {
		return nil, "", err
	}
	hapMap, err := RenderHaproxyMap(n)
	if err != nil {
		return nil, "", err
	}
	stArgs, err := RenderShadowTLSArgs(n)
	if err != nil {
		return nil, "", err
	}
	files := []model.StaticFile{
		{Path: XrayConfigPath, Content: string(xrayCfg), Mode: "0600"},
		{Path: HaproxyConfigPath, Content: string(hapCfg), Mode: "0644"},
		{Path: ShadowTLSArgsPath, Content: string(stArgs), Mode: "0600"},
		{Path: HaproxyMapPath, Content: string(hapMap), Mode: "0644"},
	}
	return files, HashFiles(files), nil
}

func HashFiles(files []model.StaticFile) string {
	h := sha256.New()
	for _, f := range files {
		h.Write([]byte(f.Path))
		h.Write([]byte{0})
		h.Write([]byte(f.Content))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

func HashJSON(v any) string {
	b, _ := json.Marshal(v)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
