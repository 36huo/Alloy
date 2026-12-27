package controller

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"alloy/internal/model"
)

const maxTemplateSize = 128 * 1024

var templatePlaceholderRe = regexp.MustCompile(`\{\{[A-Z0-9_]+\}\}`)

const defaultClashTemplate = `mixed-port: 7890
allow-lan: true
mode: Rule
log-level: info
external-controller: :50909
secret: alloy-local-api
redir-udp: true
dns:
  enable: true
  listen: 127.0.0.1:1053
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  fake-ip-filter:
    - "*.lan"
    - "*.local"
    - localhost
    - 127.*
    - "*.msftconnecttest.com"
    - "*.msftncsi.com"
  default-nameserver:
    - 223.5.5.5
    - 119.29.29.29
  nameserver:
    - 223.5.5.5
    - 119.29.29.29
rule-providers:
  custom1:
    type: inline
    behavior: classical
    payload:
      - DOMAIN-SUFFIX,www.baidu.com
      - DOMAIN-SUFFIX,baidu.com
      - IP-CIDR,114.114.114.114/32
  custom2:
    type: inline
    behavior: classical
    payload:
      - DOMAIN-SUFFIX,www.baidu.com
      - DOMAIN-SUFFIX,baidu.com
      - IP-CIDR,114.114.114.114/32
{{PROXIES}}
proxy-groups:
  - name: 手工选择
    type: select
    proxies: [自动选择, DIRECT, {{PROXY_NAMES}}]
  - name: 自动选择
    type: url-test
    url: http://www.gstatic.com/generate_204
    interval: 300
    proxies: [{{PROXY_NAMES}}]
  - name: AI服务
    type: select
    proxies: [手工选择, 自动选择, DIRECT, {{PROXY_NAMES}}]
  - name: 自定义1
    type: select
    proxies: [DIRECT, 手工选择, 自动选择, {{PROXY_NAMES}}]
  - name: 自定义2
    type: select
    proxies: [DIRECT, 手工选择, 自动选择, {{PROXY_NAMES}}]
  - name: 苹果服务
    type: select
    proxies: [DIRECT, 手工选择, 自动选择, {{PROXY_NAMES}}]
  - name: 其他
    type: select
    proxies: [手工选择, 自动选择, DIRECT, {{PROXY_NAMES}}]
rules:
  - DOMAIN-SUFFIX,huggingface.co,DIRECT
  - DOMAIN-SUFFIX,hf.co,DIRECT
  - DOMAIN-SUFFIX,hf-mirror.com,DIRECT
  - DOMAIN-SUFFIX,xethub.com,DIRECT
  - RULE-SET,custom1,自定义1
  - RULE-SET,custom2,自定义2
  - DOMAIN-SUFFIX,openai.com,AI服务
  - DOMAIN-SUFFIX,chatgpt.com,AI服务
  - DOMAIN-SUFFIX,oaistatic.com,AI服务
  - DOMAIN-SUFFIX,oaiusercontent.com,AI服务
  - DOMAIN-SUFFIX,anthropic.com,AI服务
  - DOMAIN-SUFFIX,claude.ai,AI服务
  - DOMAIN-SUFFIX,googleapis.com,AI服务
  - DOMAIN-SUFFIX,google.com,AI服务
  - DOMAIN-SUFFIX,gstatic.com,AI服务
  - DOMAIN-SUFFIX,googleusercontent.com,AI服务
  - DOMAIN-SUFFIX,icloud.com,苹果服务
  - DOMAIN-SUFFIX,apple.com,苹果服务
  - GEOIP,LAN,DIRECT
  - GEOIP,CN,DIRECT
  - GEOSITE,private,DIRECT
  - GEOSITE,cn,DIRECT
  - MATCH,其他
`

const defaultSurgeTemplate = `{{MANAGED_CONFIG}}

[General]
loglevel = notify
bypass-system = true
skip-proxy = 127.0.0.1,192.168.0.0/16,10.0.0.0/8,172.16.0.0/12,100.64.0.0/10,localhost,*.local,e.crashlytics.com,captive.apple.com,::ffff:0:0:0:0/1,::ffff:128:0:0:0/1
bypass-tun = 192.168.0.0/16,10.0.0.0/8,172.16.0.0/12
dns-server = 119.29.29.29,223.5.5.5

[Proxy]
DIRECT = direct
🎯 全球直连 = direct
{{PROXY_LINES}}

[Proxy Group]
🔰 节点选择 = select,♻️ 自动选择,🎯 全球直连,{{PROXY_NAMES}}
♻️ 自动选择 = url-test,{{PROXY_NAMES}},url=http://www.gstatic.com/generate_204,interval=300,timeout=5
🤖 AI服务 = select,🔰 节点选择,♻️ 自动选择,🎯 全球直连
🍎 苹果服务 = select,🎯 全球直连,🔰 节点选择,♻️ 自动选择
🐟 漏网之鱼 = select,🔰 节点选择,🎯 全球直连,♻️ 自动选择

[Rule]
DOMAIN-SUFFIX,huggingface.co,DIRECT
DOMAIN-SUFFIX,hf.co,DIRECT
DOMAIN-SUFFIX,hf-mirror.com,DIRECT
DOMAIN-SUFFIX,xethub.com,DIRECT
DOMAIN-SUFFIX,openai.com,🤖 AI服务
DOMAIN-SUFFIX,chatgpt.com,🤖 AI服务
DOMAIN-SUFFIX,oaistatic.com,🤖 AI服务
DOMAIN-SUFFIX,oaiusercontent.com,🤖 AI服务
DOMAIN-SUFFIX,anthropic.com,🤖 AI服务
DOMAIN-SUFFIX,claude.ai,🤖 AI服务
DOMAIN-SUFFIX,googleapis.com,🤖 AI服务
DOMAIN-SUFFIX,google.com,🤖 AI服务
DOMAIN-SUFFIX,gstatic.com,🤖 AI服务
DOMAIN-SUFFIX,googleusercontent.com,🤖 AI服务
DOMAIN-SUFFIX,icloud.com,🍎 苹果服务
DOMAIN-SUFFIX,apple.com,🍎 苹果服务
GEOIP,CN,🎯 全球直连
FINAL,🐟 漏网之鱼
`

var (
	clashAllowedPH = map[string]bool{"{{PROXIES}}": true, "{{PROXY_NAMES}}": true}
	surgeAllowedPH = map[string]bool{"{{MANAGED_CONFIG}}": true, "{{PROXY_LINES}}": true, "{{PROXY_NAMES}}": true}
)

func checkTemplatePlaceholders(tpl string, allowed map[string]bool, required string) error {
	if len(tpl) > maxTemplateSize {
		return fmt.Errorf("模板超过 %d KB 限制", maxTemplateSize/1024)
	}
	if !strings.Contains(tpl, required) {
		return fmt.Errorf("模板必须包含占位符 %s", required)
	}
	for _, m := range templatePlaceholderRe.FindAllString(tpl, -1) {
		if !allowed[m] {
			return fmt.Errorf("不支持的占位符 %s", m)
		}
	}
	return nil
}

func clashProxySection(nodes []model.Node, u *model.User) (string, error) {
	proxies := make([]clashProxy, 0, len(nodes))
	names := subProxyNames(nodes)
	for i := range nodes {
		proxies = append(proxies, makeClashProxy(&nodes[i], u, names[i]))
	}
	b, err := yaml.Marshal(struct {
		Proxies []clashProxy `yaml:"proxies"`
	}{Proxies: proxies})
	if err != nil {
		return "", err
	}
	return strings.TrimRight(string(b), "\n"), nil
}

func quickClashProxies(names []string) string {
	b, _ := yaml.Marshal(struct {
		Proxies []map[string]any `yaml:"proxies"`
	}{Proxies: []map[string]any{{"name": names[0], "type": "vless"}}})
	return strings.TrimRight(string(b), "\n")
}

func clashFlowNames(names []string) string {
	quoted := make([]string, len(names))
	for i, n := range names {
		quoted[i] = strconv.Quote(n)
	}
	return strings.Join(quoted, ", ")
}

func applyTemplate(tpl string, placeholders map[string]string) string {
	lines := strings.Split(tpl, "\n")
	out := make([]string, 0, len(lines)+8)
	keys := make([]string, 0, len(placeholders))
	for k := range placeholders {
		keys = append(keys, k)
	}
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if val, ok := placeholders[trimmed]; ok && strings.Contains(val, "\n") {
			indent := line[:len(line)-len(strings.TrimLeft(line, " \t"))]
			for _, vl := range strings.Split(val, "\n") {
				out = append(out, indent+vl)
			}
			continue
		}
		for _, k := range keys {
			line = strings.ReplaceAll(line, k, placeholders[k])
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n")
}

func validateClashTemplate(tpl string) error {
	if err := checkTemplatePlaceholders(tpl, clashAllowedPH, "{{PROXIES}}"); err != nil {
		return err
	}
	sample := applyTemplate(tpl, map[string]string{
		"{{PROXIES}}":     quickClashProxies([]string{"test"}),
		"{{PROXY_NAMES}}": `"test"`,
	})
	var v any
	if err := yaml.Unmarshal([]byte(sample), &v); err != nil {
		return fmt.Errorf("Clash 模板 YAML 解析失败: %v", err)
	}
	return nil
}

func validateSurgeTemplate(tpl string) error {
	if err := checkTemplatePlaceholders(tpl, surgeAllowedPH, "{{PROXY_LINES}}"); err != nil {
		return err
	}
	if !strings.Contains(tpl, "[Proxy]") {
		return errors.New("Surge 模板必须包含 [Proxy] 段")
	}
	return nil
}

func renderClashTemplate(tpl string, nodes []model.Node, u *model.User) ([]byte, error) {
	proxies, err := clashProxySection(nodes, u)
	if err != nil {
		return nil, err
	}
	names := subProxyNames(nodes)
	sort.Strings(names)
	out := applyTemplate(tpl, map[string]string{
		"{{PROXIES}}":     proxies,
		"{{PROXY_NAMES}}": clashFlowNames(names),
	})
	return []byte(out), nil
}

func surgeProxyLine(n *model.Node, name string, u *model.User) string {
	if n.IsVLESSWS() {
		line := fmt.Sprintf("%s = vless, %s, %d, username=%s, tls=true, sni=%s, ws=true, ws-path=%s",
			name, n.PublicHost, n.PublicPort, u.UUID, n.SubscriptionSNI(), n.SubscriptionWSPath())
		if host := strings.TrimSpace(n.WSHost); host != "" {
			line += ", ws-headers=Host:" + host
		}
		return line
	}
	return fmt.Sprintf("%s = vless, %s, %d, username=%s, flow=xtls-rprx-vision, sni=%s, reality-public-key=%s, reality-short-id=%s",
		name, n.PublicHost, n.PublicPort, u.UUID, n.RealitySNI, n.RealityPublicKey, n.RealityShortID)
}

func surgeProxyLines(nodes []model.Node, u *model.User) string {
	names := subProxyNames(nodes)
	lines := make([]string, 0, len(nodes))
	for i := range nodes {
		lines = append(lines, surgeProxyLine(&nodes[i], names[i], u))
	}
	return strings.Join(lines, "\n")
}

func renderSurgeTemplate(tpl string, nodes []model.Node, u *model.User, managedURL string) []byte {
	names := subProxyNames(nodes)
	sort.Strings(names)
	out := applyTemplate(tpl, map[string]string{
		"{{MANAGED_CONFIG}}": "#!MANAGED-CONFIG " + managedURL + " interval=86400 strict=false",
		"{{PROXY_LINES}}":    surgeProxyLines(nodes, u),
		"{{PROXY_NAMES}}":    strings.Join(names, ","),
	})
	return []byte(out)
}

// effectiveDefaultTemplates returns the admin-configured default templates,
// falling back to the built-in defaults when not set.
func (s *Server) effectiveDefaultTemplates() (clash, surge string, clashCustom, surgeCustom bool) {
	clash, _ = s.store.GetSetting("default_clash_template")
	surge, _ = s.store.GetSetting("default_surge_template")
	if strings.TrimSpace(clash) == "" {
		clash = defaultClashTemplate
	} else {
		clashCustom = true
	}
	if strings.TrimSpace(surge) == "" {
		surge = defaultSurgeTemplate
	} else {
		surgeCustom = true
	}
	return
}
