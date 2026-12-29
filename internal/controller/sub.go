package controller

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"alloy/internal/model"
)

func writeSubErr(w http.ResponseWriter, status int, msg string) {
	if msg == "" {
		w.WriteHeader(status)
		return
	}
	writeErr(w, status, msg)
}

func (s *Server) subscriptionUser(r *http.Request) (*model.User, int, string) {
	token := r.PathValue("token")
	if token == "" {
		return nil, http.StatusForbidden, ""
	}
	u, err := s.store.GetUserBySubToken(token)
	if err != nil || u == nil {
		// Return the same bare 403 for unknown tokens as for disabled/expired
		// accounts or User-Agent mismatches, so token existence is not leaked.
		return nil, http.StatusForbidden, ""
	}
	now := time.Now().Unix()
	if !u.Enabled || (u.ExpiresAt > 0 && now > u.ExpiresAt) {
		return nil, http.StatusForbidden, ""
	}
	if !uaAllowed(u.SubUAFilter, r.UserAgent()) {
		// Do not reveal whether the token exists or why it was rejected.
		return nil, http.StatusForbidden, ""
	}
	return u, http.StatusOK, ""
}

// uaAllowed performs a strict, case-sensitive match against the complete
// User-Agent string. Each user must always have a non-empty UA value.
func uaAllowed(filter, ua string) bool {
	filter = strings.TrimSpace(filter)
	if filter == "" {
		return false
	}
	return ua == filter
}

func (s *Server) setSubHeaders(w http.ResponseWriter, u *model.User, filename string) {
	defReset := s.store.DefaultResetDay()
	loc := s.store.Timezone()
	rd := u.ResetDay
	if rd < 1 || rd > 31 {
		rd = defReset
	}
	start, _ := model.CycleBounds(time.Now(), rd, loc)
	up, down := s.usage.SumUserCycle(u.ID, model.CycleKey(start))
	h := fmt.Sprintf("upload=%d; download=%d; total=%d; expire=%d", up, down, u.QuotaBytes, u.ExpiresAt)
	w.Header().Set("Subscription-Userinfo", h)
	w.Header().Set("Profile-Update-Interval", "12")
	if filename != "" {
		w.Header().Set("Content-Disposition", fmt.Sprintf(`inline; filename="%s"`, filename))
	}
}

// usableNodes returns all enabled nodes for subscriptions. Offline, drained
// and manual-drain nodes are intentionally included with a status emoji so
// clients keep seeing the full node list and can pick working nodes themselves.
func (s *Server) usableNodes(now time.Time) ([]model.Node, error) {
	nodes, err := s.store.ListNodes()
	if err != nil {
		return nil, err
	}
	statuses, err := s.store.ListNodeStatuses()
	if err != nil {
		return nil, err
	}
	out := make([]model.Node, 0, len(nodes))
	for _, n := range nodes {
		if !n.Enabled {
			continue
		}
		emoji := "⛔"
		if st, ok := statuses[n.ID]; ok {
			online := st.LastSeen > 0 && now.Unix()-st.LastSeen <= 60
			if online && !st.Drained && !n.ManualDrain {
				emoji = "✅"
			}
		}
		n.SubStatusEmoji = emoji
		out = append(out, n)
	}
	return out, nil
}

// ---- VLESS-only subscription formats (ShadowTLS is not exposed to users yet) ----

func vlessLink(n *model.Node, name string, u *model.User) string {
	q := url.Values{}
	q.Set("encryption", "none")
	q.Set("fp", "chrome")
	if n.IsVLESSWS() {
		q.Set("type", "ws")
		q.Set("security", "tls")
		q.Set("sni", n.SubscriptionSNI())
		q.Set("path", n.SubscriptionWSPath())
		if host := strings.TrimSpace(n.WSHost); host != "" {
			q.Set("host", host)
		}
	} else {
		q.Set("type", "tcp")
		q.Set("security", "reality")
		q.Set("pbk", n.RealityPublicKey)
		q.Set("sni", n.RealitySNI)
		q.Set("sid", n.RealityShortID)
		q.Set("spx", "/")
		q.Set("support-x25519mlkem768", "true")
		q.Set("flow", "xtls-rprx-vision")
		q.Set("headerType", "none")
	}
	host := n.PublicHost
	port := n.PublicPort
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	frag := strings.ReplaceAll(url.QueryEscape(name), "+", "%20")
	return fmt.Sprintf("vless://%s@%s:%d?%s#%s", u.UUID, host, port, q.Encode(), frag)
}

func sanitizeProxyName(s string) string {
	s = strings.TrimSpace(s)
	s = strings.NewReplacer(" ", "-", ",", "-", "=", "-", "\n", "-", "\r", "-", "#", "").Replace(s)
	if s == "" {
		s = "node"
	}
	return "vless@" + s
}

func billingFactorLabel(pct int) string {
	if pct%100 == 0 {
		return fmt.Sprintf("%dx", pct/100)
	}
	s := fmt.Sprintf("%.2f", float64(pct)/100)
	s = strings.TrimRight(strings.TrimRight(s, "0"), ".")
	return s + "x"
}

func subProxyNames(nodes []model.Node) []string {
	used := map[string]bool{}
	names := make([]string, len(nodes))
	for i, n := range nodes {
		base := sanitizeProxyName(n.Name)
		label := "[" + billingFactorLabel(n.Policy().EffectiveUserBillingFactor()) + "]"
		name := base + label
		if used[name] {
			name = fmt.Sprintf("%s-%d%s", base, n.ID, label)
		}
		used[name] = true
		if n.SubStatusEmoji != "" {
			name += " " + n.SubStatusEmoji
		}
		names[i] = name
	}
	return names
}

func hfDomainRules(policy string) []string {
	out := make([]string, 0, len(model.HuggingFaceDomains))
	for _, d := range model.HuggingFaceDomains {
		out = append(out, "DOMAIN-SUFFIX,"+d+","+policy)
	}
	return out
}

var subAIDomains = []string{
	"openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com",
	"anthropic.com", "claude.ai", "googleapis.com", "google.com",
	"gstatic.com", "googleusercontent.com",
}

func vlessLinks(nodes []model.Node, u *model.User) []string {
	names := subProxyNames(nodes)
	type namedNode struct {
		node model.Node
		name string
	}
	items := make([]namedNode, 0, len(nodes))
	for i := range nodes {
		items = append(items, namedNode{node: nodes[i], name: names[i]})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].name < items[j].name })
	lines := make([]string, 0, len(items))
	for _, it := range items {
		lines = append(lines, vlessLink(&it.node, it.name, u))
	}
	return lines
}

func writeSubText(w http.ResponseWriter, contentType string, data []byte) {
	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (s *Server) handleSubClash(w http.ResponseWriter, r *http.Request) {
	u, status, msg := s.subscriptionUser(r)
	if u == nil {
		writeSubErr(w, status, msg)
		return
	}
	nodes, err := s.usableNodes(time.Now())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	var b []byte
	defClash, _, adminClashCustom, _ := s.effectiveDefaultTemplates()
	tpl := strings.TrimSpace(u.ClashTemplate)
	usingCustom := tpl != ""
	if !usingCustom {
		tpl = defClash
	}
	if len(nodes) == 0 && !usingCustom && !adminClashCustom {
		b, err = buildClashConfig(nodes, u)
	} else {
		b, err = renderClashTemplate(tpl, nodes, u)
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.setSubHeaders(w, u, "alloy-clash.yaml")
	writeSubText(w, "application/yaml; charset=utf-8", b)
}

func (s *Server) handleSubSurge(w http.ResponseWriter, r *http.Request) {
	u, status, msg := s.subscriptionUser(r)
	if u == nil {
		writeSubErr(w, status, msg)
		return
	}
	nodes, err := s.usableNodes(time.Now())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	var b []byte
	_, defSurge, _, adminSurgeCustom := s.effectiveDefaultTemplates()
	tpl := strings.TrimSpace(u.SurgeTemplate)
	usingCustom := tpl != ""
	if !usingCustom {
		tpl = defSurge
	}
	if len(nodes) == 0 && !usingCustom && !adminSurgeCustom {
		b = buildSurgeProfile(nodes, u, requestSubURL(r))
	} else {
		b = renderSurgeTemplate(tpl, nodes, u, requestSubURL(r))
	}
	s.setSubHeaders(w, u, "alloy-surge.conf")
	writeSubText(w, "text/plain; charset=utf-8", b)
}

func (s *Server) handleSubV2rayn(w http.ResponseWriter, r *http.Request) {
	s.writeV2rayN(w, r)
}

func (s *Server) writeV2rayN(w http.ResponseWriter, r *http.Request) {
	u, status, msg := s.subscriptionUser(r)
	if u == nil {
		writeSubErr(w, status, msg)
		return
	}
	nodes, err := s.usableNodes(time.Now())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	text := strings.Join(vlessLinks(nodes, u), "\n") + "\n"
	s.setSubHeaders(w, u, "alloy-v2rayn.txt")
	writeSubText(w, "text/plain; charset=utf-8", []byte(base64.StdEncoding.EncodeToString([]byte(text))))
}

func requestSubURL(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	if p := r.Header.Get("X-Forwarded-Proto"); p != "" {
		scheme = strings.TrimSpace(strings.Split(p, ",")[0])
	}
	host := r.Host
	if h := r.Header.Get("X-Forwarded-Host"); h != "" {
		host = strings.TrimSpace(strings.Split(h, ",")[0])
	}
	return scheme + "://" + host + r.URL.Path
}

// ---- Clash / Mihomo ----

type clashConfig struct {
	MixedPort          int                `yaml:"mixed-port"`
	AllowLan           bool               `yaml:"allow-lan"`
	Mode               string             `yaml:"mode"`
	LogLevel           string             `yaml:"log-level"`
	ExternalController string             `yaml:"external-controller"`
	Secret             string             `yaml:"secret"`
	RedirUDP           bool               `yaml:"redir-udp"`
	DNS                clashDNS           `yaml:"dns"`
	RuleProviders      clashRuleProviders `yaml:"rule-providers"`
	Proxies            []clashProxy       `yaml:"proxies"`
	ProxyGroups        []clashGroup       `yaml:"proxy-groups"`
	Rules              []string           `yaml:"rules"`
}

type clashRuleProvider struct {
	Type     string   `yaml:"type"`
	Behavior string   `yaml:"behavior"`
	Payload  []string `yaml:"payload"`
}

type clashRuleProviders struct {
	Custom1 clashRuleProvider `yaml:"custom1"`
	Custom2 clashRuleProvider `yaml:"custom2"`
}

type clashDNS struct {
	Enable            bool     `yaml:"enable"`
	Listen            string   `yaml:"listen"`
	EnhancedMode      string   `yaml:"enhanced-mode"`
	FakeIPRange       string   `yaml:"fake-ip-range"`
	FakeIPFilter      []string `yaml:"fake-ip-filter"`
	DefaultNameserver []string `yaml:"default-nameserver"`
	Nameserver        []string `yaml:"nameserver"`
}

type clashRealityOpts struct {
	PublicKey             string `yaml:"public-key"`
	ShortID               string `yaml:"short-id"`
	SupportX25519MLKEM768 bool   `yaml:"support-x25519mlkem768,omitempty"`
}

type clashWSOpts struct {
	Path    string            `yaml:"path,omitempty"`
	Headers map[string]string `yaml:"headers,omitempty"`
}

type clashProxy struct {
	Name              string            `yaml:"name"`
	Server            string            `yaml:"server"`
	Port              int               `yaml:"port"`
	Type              string            `yaml:"type"`
	UUID              string            `yaml:"uuid"`
	Network           string            `yaml:"network"`
	UDP               bool              `yaml:"udp"`
	TLS               bool              `yaml:"tls"`
	Flow              string            `yaml:"flow,omitempty"`
	Servername        string            `yaml:"servername"`
	RealityOpts       *clashRealityOpts `yaml:"reality-opts,omitempty"`
	WSOpts            *clashWSOpts      `yaml:"ws-opts,omitempty"`
	ClientFingerprint string            `yaml:"client-fingerprint"`
}

type clashGroup struct {
	Name     string   `yaml:"name"`
	Type     string   `yaml:"type"`
	URL      string   `yaml:"url,omitempty"`
	Interval int      `yaml:"interval,omitempty"`
	Proxies  []string `yaml:"proxies"`
}

func makeClashProxy(n *model.Node, u *model.User, name string) clashProxy {
	if n.IsVLESSWS() {
		wsOpts := &clashWSOpts{Path: n.SubscriptionWSPath()}
		if host := strings.TrimSpace(n.WSHost); host != "" {
			wsOpts.Headers = map[string]string{"Host": host}
		}
		return clashProxy{
			Name:              name,
			Server:            n.PublicHost,
			Port:              n.PublicPort,
			Type:              "vless",
			UUID:              u.UUID,
			Network:           "ws",
			UDP:               true,
			TLS:               true,
			Servername:        n.SubscriptionSNI(),
			WSOpts:            wsOpts,
			ClientFingerprint: "chrome",
		}
	}
	return clashProxy{
		Name:       name,
		Server:     n.PublicHost,
		Port:       n.PublicPort,
		Type:       "vless",
		UUID:       u.UUID,
		Network:    "tcp",
		UDP:        true,
		TLS:        true,
		Flow:       "xtls-rprx-vision",
		Servername: n.RealitySNI,
		RealityOpts: &clashRealityOpts{
			PublicKey:             n.RealityPublicKey,
			ShortID:               n.RealityShortID,
			SupportX25519MLKEM768: true,
		},
		// Mihomo only supports chrome/firefox/safari/ios/android/edge/360/qq/random
		// fingerprints; chrome also carries the X25519MLKEM768 key share required
		// by Xray-core v26.9.8+ REALITY servers.
		ClientFingerprint: "chrome",
	}
}

func buildClashConfig(nodes []model.Node, u *model.User) ([]byte, error) {
	names := subProxyNames(nodes)
	proxies := make([]clashProxy, 0, len(nodes))
	for i := range nodes {
		proxies = append(proxies, makeClashProxy(&nodes[i], u, names[i]))
	}
	var groups []clashGroup
	var rules []string
	if len(names) > 0 {
		groups = []clashGroup{
			{Name: "手工选择", Type: "select", Proxies: append([]string{"自动选择", "DIRECT"}, names...)},
			{Name: "自动选择", Type: "url-test", URL: "http://www.gstatic.com/generate_204", Interval: 300, Proxies: append([]string{}, names...)},
			{Name: "AI服务", Type: "select", Proxies: append([]string{"手工选择", "自动选择", "DIRECT"}, names...)},
			{Name: "自定义1", Type: "select", Proxies: append([]string{"DIRECT", "手工选择", "自动选择"}, names...)},
			{Name: "自定义2", Type: "select", Proxies: append([]string{"DIRECT", "手工选择", "自动选择"}, names...)},
			{Name: "苹果服务", Type: "select", Proxies: append([]string{"DIRECT", "手工选择", "自动选择"}, names...)},
			{Name: "其他", Type: "select", Proxies: append([]string{"手工选择", "自动选择", "DIRECT"}, names...)},
		}
		rules = append(rules, hfDomainRules("DIRECT")...)
		rules = append(rules, "RULE-SET,custom1,自定义1", "RULE-SET,custom2,自定义2")
		for _, d := range subAIDomains {
			rules = append(rules, "DOMAIN-SUFFIX,"+d+",AI服务")
		}
		rules = append(rules,
			"DOMAIN-SUFFIX,icloud.com,苹果服务",
			"DOMAIN-SUFFIX,apple.com,苹果服务",
			"GEOIP,LAN,DIRECT",
			"GEOIP,CN,DIRECT",
			"GEOSITE,private,DIRECT",
			"GEOSITE,cn,DIRECT",
			"MATCH,其他",
		)
	} else {
		groups = []clashGroup{
			{Name: "手工选择", Type: "select", Proxies: []string{"DIRECT"}},
			{Name: "其他", Type: "select", Proxies: []string{"DIRECT"}},
		}
		rules = []string{"MATCH,DIRECT"}
	}
	customPayload := []string{
		"DOMAIN-SUFFIX,www.baidu.com",
		"DOMAIN-SUFFIX,baidu.com",
		"IP-CIDR,114.114.114.114/32",
	}
	cfg := clashConfig{
		MixedPort:          7890,
		AllowLan:           true,
		Mode:               "Rule",
		LogLevel:           "info",
		ExternalController: ":50909",
		Secret:             "alloy-local-api",
		RedirUDP:           true,
		RuleProviders: clashRuleProviders{
			Custom1: clashRuleProvider{Type: "inline", Behavior: "classical", Payload: append([]string{}, customPayload...)},
			Custom2: clashRuleProvider{Type: "inline", Behavior: "classical", Payload: append([]string{}, customPayload...)},
		},
		DNS: clashDNS{
			Enable:            true,
			Listen:            "127.0.0.1:1053",
			EnhancedMode:      "fake-ip",
			FakeIPRange:       "198.18.0.1/16",
			FakeIPFilter:      []string{"*.lan", "*.local", "localhost", "127.*", "*.msftconnecttest.com", "*.msftncsi.com"},
			DefaultNameserver: []string{"223.5.5.5", "119.29.29.29"},
			Nameserver:        []string{"223.5.5.5", "119.29.29.29"},
		},
		Proxies:     proxies,
		ProxyGroups: groups,
		Rules:       rules,
	}
	b, err := yaml.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	return b, nil
}

// ---- Surge ----

func buildSurgeProfile(nodes []model.Node, u *model.User, managedURL string) []byte {
	names := subProxyNames(nodes)
	var b strings.Builder
	b.WriteString("#!MANAGED-CONFIG " + managedURL + " interval=86400 strict=false\n\n")
	b.WriteString("[General]\n")
	b.WriteString("loglevel = notify\n")
	b.WriteString("bypass-system = true\n")
	b.WriteString("skip-proxy = 127.0.0.1,192.168.0.0/16,10.0.0.0/8,172.16.0.0/12,100.64.0.0/10,localhost,*.local,e.crashlytics.com,captive.apple.com,::ffff:0:0:0:0/1,::ffff:128:0:0:0/1\n")
	b.WriteString("bypass-tun = 192.168.0.0/16,10.0.0.0/8,172.16.0.0/12\n")
	b.WriteString("dns-server = 119.29.29.29,223.5.5.5\n\n")
	b.WriteString("[Proxy]\n")
	b.WriteString("DIRECT = direct\n")
	b.WriteString("🎯 全球直连 = direct\n")
	for i := range nodes {
		b.WriteString(surgeProxyLine(&nodes[i], names[i], u) + "\n")
	}
	b.WriteString("\n[Proxy Group]\n")
	if len(names) > 0 {
		nodeList := strings.Join(names, ",")
		fmt.Fprintf(&b, "🔰 节点选择 = select,♻️ 自动选择,🎯 全球直连,%s\n", nodeList)
		fmt.Fprintf(&b, "♻️ 自动选择 = url-test,%s,url=http://www.gstatic.com/generate_204,interval=300,timeout=5\n", nodeList)
		b.WriteString("🤖 AI服务 = select,🔰 节点选择,♻️ 自动选择,🎯 全球直连\n")
		b.WriteString("🍎 苹果服务 = select,🎯 全球直连,🔰 节点选择,♻️ 自动选择\n")
		b.WriteString("🐟 漏网之鱼 = select,🔰 节点选择,🎯 全球直连,♻️ 自动选择\n")
	} else {
		b.WriteString("🔰 节点选择 = select,🎯 全球直连\n")
		b.WriteString("🤖 AI服务 = select,🔰 节点选择,🎯 全球直连\n")
		b.WriteString("🍎 苹果服务 = select,🎯 全球直连,🔰 节点选择\n")
		b.WriteString("🐟 漏网之鱼 = select,🔰 节点选择,🎯 全球直连\n")
	}
	b.WriteString("\n[Rule]\n")
	for _, r := range hfDomainRules("DIRECT") {
		b.WriteString(r + "\n")
	}
	for _, d := range subAIDomains {
		fmt.Fprintf(&b, "DOMAIN-SUFFIX,%s,🤖 AI服务\n", d)
	}
	b.WriteString("DOMAIN-SUFFIX,icloud.com,🍎 苹果服务\n")
	b.WriteString("DOMAIN-SUFFIX,apple.com,🍎 苹果服务\n")
	b.WriteString("GEOIP,CN,🎯 全球直连\n")
	b.WriteString("FINAL,🐟 漏网之鱼\n")
	return []byte(b.String())
}

// ---- sing-box (kept as VLESS-only compatibility endpoint) ----

func (s *Server) handleSubSingbox(w http.ResponseWriter, r *http.Request) {
	u, status, msg := s.subscriptionUser(r)
	if u == nil {
		writeSubErr(w, status, msg)
		return
	}
	nodes, err := s.usableNodes(time.Now())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	cfg := buildSingboxConfig(u, nodes)
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.setSubHeaders(w, u, "alloy-singbox.json")
	writeSubText(w, "application/json; charset=utf-8", append(b, '\n'))
}

func (s *Server) handleSubLinks(w http.ResponseWriter, r *http.Request) {
	s.writeV2rayN(w, r)
}

func buildSingboxConfig(u *model.User, nodes []model.Node) map[string]any {
	names := subProxyNames(nodes)
	outbounds := []any{}
	autoTags := []string{}
	for i := range nodes {
		n := nodes[i]
		tag := "vless-" + strconv.FormatInt(n.ID, 10)
		if n.IsVLESSWS() {
			transport := map[string]any{"type": "ws", "path": n.SubscriptionWSPath()}
			if host := strings.TrimSpace(n.WSHost); host != "" {
				transport["headers"] = map[string]any{"Host": host}
			}
			outbounds = append(outbounds, map[string]any{
				"type":        "vless",
				"tag":         tag,
				"server":      n.PublicHost,
				"server_port": n.PublicPort,
				"uuid":        u.UUID,
				"tls": map[string]any{
					"enabled":     true,
					"server_name": n.SubscriptionSNI(),
					"utls":        map[string]any{"enabled": true, "fingerprint": "chrome"},
				},
				"transport": transport,
			})
		} else {
			outbounds = append(outbounds, map[string]any{
				"type":        "vless",
				"tag":         tag,
				"server":      n.PublicHost,
				"server_port": n.PublicPort,
				"uuid":        u.UUID,
				"flow":        "xtls-rprx-vision",
				"tls": map[string]any{
					"enabled":     true,
					"server_name": n.RealitySNI,
					"utls":        map[string]any{"enabled": true, "fingerprint": "chrome"},
					"reality": map[string]any{
						"enabled":    true,
						"public_key": n.RealityPublicKey,
						"short_id":   n.RealityShortID,
					},
				},
			})
		}
		autoTags = append(autoTags, tag)
		_ = names[i]
	}
	selectorTargets := []string{"direct"}
	defaultTarget := "direct"
	if len(autoTags) > 0 {
		outbounds = append(outbounds, map[string]any{
			"type":      "urltest",
			"tag":       "auto",
			"outbounds": autoTags,
			"url":       "https://www.gstatic.com/generate_204",
			"interval":  "1m",
			"tolerance": 50,
		})
		selectorTargets = append([]string{"auto"}, autoTags...)
		defaultTarget = "auto"
	}
	outbounds = append(outbounds, map[string]any{
		"type":      "selector",
		"tag":       "select",
		"outbounds": selectorTargets,
		"default":   defaultTarget,
	})
	outbounds = append(outbounds, map[string]any{"type": "direct", "tag": "direct"})
	return map[string]any{
		"log": map[string]any{"level": "info"},
		"inbounds": []any{
			map[string]any{
				"type":        "mixed",
				"tag":         "mixed-in",
				"listen":      "127.0.0.1",
				"listen_port": 2080,
			},
		},
		"outbounds": outbounds,
		"route": map[string]any{
			"final":                 "select",
			"auto_detect_interface": true,
		},
	}
}
