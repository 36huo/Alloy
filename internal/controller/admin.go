package controller

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/curve25519"

	"alloy/internal/configgen"
	"alloy/internal/model"
)

type nodeRequest struct {
	NodeType             string           `json:"node_type"`
	Name                 string           `json:"name"`
	PublicHost           string           `json:"public_host"`
	PublicPort           int              `json:"public_port"`
	RealitySNI           string           `json:"reality_sni"`
	RealityTarget        string           `json:"reality_target"`
	ShadowTLSSNI         string           `json:"shadowtls_sni"`
	ShadowTLSTarget      string           `json:"shadowtls_target"`
	ShadowTLSPassword    string           `json:"shadowtls_password"`
	FallbackTarget       string           `json:"fallback_target"`
	ExtraSNIRoutes       []model.SNIRoute `json:"extra_sni_routes"`
	XrayCustomRules      []map[string]any `json:"xray_custom_rules"`
	ResetDay             int              `json:"reset_day"`
	Enabled              *bool            `json:"enabled"`
	ShadowTLSPort        int              `json:"shadowtls_port"`
	XrayRealityPort      int              `json:"xray_reality_port"`
	XraySSPort           int              `json:"xray_ss_port"`
	XrayAPIPort          int              `json:"xray_api_port"`
	APIURL               string           `json:"api_url"`
	ProviderQuotaBytes   int64            `json:"provider_quota_bytes"`
	ProviderResetDay     int              `json:"provider_reset_day"`
	ProviderResetTime    string           `json:"provider_reset_time"`
	ProviderCountMode    string           `json:"provider_count_mode"`
	ProviderDrainPercent int              `json:"provider_drain_percent"`
	UserBillingFactor    int              `json:"user_billing_factor"`
	APIToken             string           `json:"api_token"`
	WSPath               string           `json:"ws_path"`
	WSHost               string           `json:"ws_host"`
	TLSSNI               string           `json:"tls_sni"`
}

func normalizeNodeType(raw string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == "" {
		return model.NodeTypeFull, nil
	}
	switch v {
	case model.NodeTypeFull, model.NodeTypeVlessWS:
		return v, nil
	}
	return "", fmt.Errorf("node_type must be full or vless_ws")
}

var resetTimeRe = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`)

func normalizeNodePolicy(req *nodeRequest) error {
	req.APIURL = strings.TrimSpace(req.APIURL)
	if req.APIURL != "" && !strings.HasPrefix(req.APIURL, "http://") && !strings.HasPrefix(req.APIURL, "https://") {
		return fmt.Errorf("api_url must start with http:// or https://")
	}
	if req.ProviderQuotaBytes < 0 {
		return fmt.Errorf("provider_quota_bytes must be >= 0")
	}
	if req.ProviderResetDay < 0 || req.ProviderResetDay > 31 {
		return fmt.Errorf("provider_reset_day must be 0..31")
	}
	if req.ProviderResetTime == "" {
		req.ProviderResetTime = "00:00"
	}
	if !resetTimeRe.MatchString(req.ProviderResetTime) {
		return fmt.Errorf("provider_reset_time must be HH:MM")
	}
	if req.ProviderCountMode == "" {
		req.ProviderCountMode = "both"
	}
	switch req.ProviderCountMode {
	case "both", "tx", "rx":
	default:
		return fmt.Errorf("provider_count_mode must be both, tx or rx")
	}
	if req.ProviderDrainPercent == 0 {
		req.ProviderDrainPercent = 90
	}
	if req.ProviderDrainPercent < 1 || req.ProviderDrainPercent > 100 {
		return fmt.Errorf("provider_drain_percent must be 1..100")
	}
	if req.UserBillingFactor < 0 || req.UserBillingFactor > 1000 {
		return fmt.Errorf("user_billing_factor must be 0..1000 (percent, 0 = auto)")
	}
	req.APIToken = strings.TrimSpace(req.APIToken)
	if req.APIToken != "" && !nodeTokenRe.MatchString(req.APIToken) {
		return fmt.Errorf("invalid api_token (use 8..128 url-safe characters)")
	}
	return nil
}

var nodeTokenRe = regexp.MustCompile(`^[A-Za-z0-9._~-]{8,128}$`)

func genRealityKeypair() (priv, pub string, err error) {
	p := make([]byte, 32)
	if _, err := cryptoRandRead(p); err != nil {
		return "", "", err
	}
	q, err := curve25519.X25519(p, curve25519.Basepoint)
	if err != nil {
		return "", "", err
	}
	return base64.RawURLEncoding.EncodeToString(p), base64.RawURLEncoding.EncodeToString(q), nil
}

func normalizeXrayRules(in []map[string]any) []map[string]any {
	if len(in) == 0 {
		return nil
	}
	out := make([]map[string]any, 0, len(in))
	for _, r := range in {
		if r == nil || len(r) == 0 {
			continue
		}
		out = append(out, r)
	}
	return out
}

func normalizeSNIRoutes(in []model.SNIRoute) []model.SNIRoute {
	out := make([]model.SNIRoute, 0, len(in))
	for _, r := range in {
		sni := strings.TrimSpace(r.SNI)
		target := strings.TrimSpace(r.Target)
		if sni == "" || target == "" {
			continue
		}
		out = append(out, model.SNIRoute{SNI: sni, Target: target})
	}
	return out
}

func (s *Server) nodeNameTaken(name string, excludeID int64) (bool, error) {
	nodes, err := s.store.ListNodes()
	if err != nil {
		return false, err
	}
	name = strings.TrimSpace(name)
	for _, n := range nodes {
		if n.ID != excludeID && strings.EqualFold(strings.TrimSpace(n.Name), name) {
			return true, nil
		}
	}
	return false, nil
}

func (s *Server) nodeByID(r *http.Request) (*model.Node, error) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		return nil, fmt.Errorf("bad id")
	}
	n, err := s.store.GetNode(id)
	if err != nil {
		return nil, err
	}
	if n == nil {
		return nil, fmt.Errorf("not found")
	}
	return n, nil
}

func (s *Server) handleCreateNode(w http.ResponseWriter, r *http.Request) {
	var req nodeRequest
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad request")
		return
	}
	nodeType, err := normalizeNodeType(req.NodeType)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	req.NodeType = nodeType
	isLite := nodeType == model.NodeTypeVlessWS
	req.Name = strings.TrimSpace(req.Name)
	if taken, err := s.nodeNameTaken(req.Name, 0); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	} else if taken {
		writeErr(w, http.StatusBadRequest, "节点名称已存在；如需复用名称请先删除原节点")
		return
	}
	req.PublicHost = strings.TrimSpace(req.PublicHost)
	req.RealitySNI = strings.TrimSpace(req.RealitySNI)
	req.ShadowTLSSNI = strings.TrimSpace(req.ShadowTLSSNI)
	req.WSPath = strings.TrimSpace(req.WSPath)
	req.WSHost = strings.TrimSpace(req.WSHost)
	req.TLSSNI = strings.TrimSpace(req.TLSSNI)
	if req.PublicPort == 0 {
		req.PublicPort = 443
	}
	if isLite {
		if req.WSPath == "" {
			req.WSPath = "/"
		}
		if req.TLSSNI == "" {
			req.TLSSNI = req.PublicHost
		}
	} else {
		if req.RealityTarget == "" && req.RealitySNI != "" {
			req.RealityTarget = req.RealitySNI + ":443"
		}
		if req.ShadowTLSTarget == "" && req.ShadowTLSSNI != "" {
			req.ShadowTLSTarget = req.ShadowTLSSNI + ":443"
		}
		if req.ShadowTLSPort == 0 {
			req.ShadowTLSPort = 10444
		}
		if req.XrayRealityPort == 0 {
			req.XrayRealityPort = 10443
		}
		if req.XraySSPort == 0 {
			req.XraySSPort = 10001
		}
		if req.XrayAPIPort == 0 {
			req.XrayAPIPort = 10085
		}
	}
	if req.APIURL == "" && req.PublicHost != "" {
		req.APIURL = "http://" + net.JoinHostPort(req.PublicHost, "8848")
	}
	if err := normalizeNodePolicy(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var priv, pub, shortID, shadowPass, ssPSK, ssMethod string
	if !isLite {
		priv, pub, err = genRealityKeypair()
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if req.ShadowTLSPassword == "" {
			req.ShadowTLSPassword = randToken(24)
		}
		shortID = hex.EncodeToString(randBytes(8))
		shadowPass = req.ShadowTLSPassword
		ssPSK = base64.StdEncoding.EncodeToString(randBytes(model.SSKeyBytes))
		ssMethod = model.SSMethod
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	n := &model.Node{
		NodeType:          nodeType,
		Name:              req.Name,
		PublicHost:        req.PublicHost,
		PublicPort:        req.PublicPort,
		RealitySNI:        req.RealitySNI,
		RealityTarget:     req.RealityTarget,
		RealityPrivateKey: priv,
		RealityPublicKey:  pub,
		RealityShortID:    shortID,
		ShadowTLSSNI:      req.ShadowTLSSNI,
		ShadowTLSTarget:   req.ShadowTLSTarget,
		ShadowTLSPassword: shadowPass,
		ShadowTLSPort:     req.ShadowTLSPort,
		XrayRealityPort:   req.XrayRealityPort,
		XraySSPort:        req.XraySSPort,
		XrayAPIPort:       req.XrayAPIPort,
		SSMethod:          ssMethod,
		SSServerPSK:       ssPSK,
		FallbackTarget:    strings.TrimSpace(req.FallbackTarget),
		ExtraSNIRoutes:    normalizeSNIRoutes(req.ExtraSNIRoutes),
		XrayCustomRules:   normalizeXrayRules(req.XrayCustomRules),
		ResetDay:          req.ResetDay,
		Enabled:           enabled,
		APIURL:            req.APIURL,
		APIToken: func() string {
			if req.APIToken != "" {
				return req.APIToken
			}
			return randToken(32)
		}(),
		ProviderQuotaBytes:   req.ProviderQuotaBytes,
		ProviderResetDay:     req.ProviderResetDay,
		ProviderResetTime:    req.ProviderResetTime,
		ProviderCountMode:    req.ProviderCountMode,
		ProviderDrainPercent: req.ProviderDrainPercent,
		UserBillingFactor:    req.UserBillingFactor,
		WSPath:               req.WSPath,
		WSHost:               req.WSHost,
		TLSSNI:               req.TLSSNI,
	}
	if err := configgen.ValidateNode(n); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	_, hash, err := configgen.RenderStatic(n)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	n.StaticHash = hash
	if _, err := s.store.CreateNode(n); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.bumpConfigVersion()
	s.store.AddAudit(adminFrom(r).Username, "node.create", fmt.Sprintf("node %d %s", n.ID, n.Name))
	writeJSON(w, http.StatusOK, map[string]any{"node": n, "token": n.APIToken})
}

func (s *Server) handleUpdateNode(w http.ResponseWriter, r *http.Request) {
	n, err := s.nodeByID(r)
	if err != nil {
		writeErr(w, http.StatusNotFound, "node not found")
		return
	}
	var req nodeRequest
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad request")
		return
	}
	typeRaw := req.NodeType
	if strings.TrimSpace(typeRaw) == "" {
		typeRaw = n.EffectiveNodeType()
	}
	nodeType, err := normalizeNodeType(typeRaw)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	req.NodeType = nodeType
	isLite := nodeType == model.NodeTypeVlessWS
	req.Name = strings.TrimSpace(req.Name)
	if taken, err := s.nodeNameTaken(req.Name, n.ID); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	} else if taken {
		writeErr(w, http.StatusBadRequest, "节点名称已存在；如需复用名称请先删除原节点")
		return
	}
	req.PublicHost = strings.TrimSpace(req.PublicHost)
	req.RealitySNI = strings.TrimSpace(req.RealitySNI)
	req.ShadowTLSSNI = strings.TrimSpace(req.ShadowTLSSNI)
	req.WSPath = strings.TrimSpace(req.WSPath)
	req.WSHost = strings.TrimSpace(req.WSHost)
	req.TLSSNI = strings.TrimSpace(req.TLSSNI)
	if req.PublicPort == 0 {
		req.PublicPort = n.PublicPort
	}
	if isLite {
		if req.WSPath == "" {
			req.WSPath = "/"
		}
		if req.TLSSNI == "" {
			req.TLSSNI = req.PublicHost
		}
	} else {
		if req.RealityTarget == "" && req.RealitySNI != "" {
			req.RealityTarget = req.RealitySNI + ":443"
		}
		if req.ShadowTLSTarget == "" && req.ShadowTLSSNI != "" {
			req.ShadowTLSTarget = req.ShadowTLSSNI + ":443"
		}
		if req.ShadowTLSPort == 0 {
			req.ShadowTLSPort = n.ShadowTLSPort
		}
		if req.XrayRealityPort == 0 {
			req.XrayRealityPort = n.XrayRealityPort
		}
		if req.XraySSPort == 0 {
			req.XraySSPort = n.XraySSPort
		}
		if req.XrayAPIPort == 0 {
			req.XrayAPIPort = n.XrayAPIPort
		}
	}
	if strings.TrimSpace(req.APIURL) == "" {
		req.APIURL = n.APIURL
	}
	if err := normalizeNodePolicy(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	n.NodeType = nodeType
	n.Name = req.Name
	n.PublicHost = req.PublicHost
	n.PublicPort = req.PublicPort
	n.RealitySNI = req.RealitySNI
	n.RealityTarget = req.RealityTarget
	n.ShadowTLSSNI = req.ShadowTLSSNI
	n.ShadowTLSTarget = req.ShadowTLSTarget
	if req.ShadowTLSPassword != "" {
		n.ShadowTLSPassword = req.ShadowTLSPassword
	}
	n.ShadowTLSPort = req.ShadowTLSPort
	n.XrayRealityPort = req.XrayRealityPort
	n.XraySSPort = req.XraySSPort
	n.XrayAPIPort = req.XrayAPIPort
	n.WSPath = req.WSPath
	n.WSHost = req.WSHost
	n.TLSSNI = req.TLSSNI
	n.FallbackTarget = strings.TrimSpace(req.FallbackTarget)
	n.ExtraSNIRoutes = normalizeSNIRoutes(req.ExtraSNIRoutes)
	n.XrayCustomRules = normalizeXrayRules(req.XrayCustomRules)
	n.ResetDay = req.ResetDay
	if req.Enabled != nil {
		n.Enabled = *req.Enabled
	}
	n.APIURL = req.APIURL
	apiTokenChanged := false
	if req.APIToken != "" && req.APIToken != n.APIToken {
		n.APIToken = req.APIToken
		apiTokenChanged = true
	}
	n.ProviderQuotaBytes = req.ProviderQuotaBytes
	n.ProviderResetDay = req.ProviderResetDay
	n.ProviderResetTime = req.ProviderResetTime
	n.ProviderCountMode = req.ProviderCountMode
	n.ProviderDrainPercent = req.ProviderDrainPercent
	n.UserBillingFactor = req.UserBillingFactor
	if err := configgen.ValidateNode(n); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	_, hash, err := configgen.RenderStatic(n)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	n.StaticHash = hash
	if err := s.store.UpdateNode(n); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if apiTokenChanged {
		if err := s.store.UpdateNodeAPIToken(n.ID, n.APIToken); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	s.bumpConfigVersion()
	s.store.AddAudit(adminFrom(r).Username, "node.update", fmt.Sprintf("node %d %s", n.ID, n.Name))
	writeJSON(w, http.StatusOK, map[string]any{"node": n})
}

func parseReleaseSHA256SUMS(data []byte, asset string) (string, error) {
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 2 {
			continue
		}
		name := strings.TrimPrefix(fields[1], "*")
		if name != asset {
			continue
		}
		h := strings.ToLower(fields[0])
		if len(h) != 64 {
			return "", fmt.Errorf("invalid sha256 for %s", asset)
		}
		if _, err := hex.DecodeString(h); err != nil {
			return "", fmt.Errorf("invalid sha256 for %s", asset)
		}
		return h, nil
	}
	return "", fmt.Errorf("asset %s not found in SHA256SUMS", asset)
}

func (s *Server) fetchReleaseSHA256(version, asset string) (string, error) {
	url := strings.TrimRight(s.releaseBase, "/") + "/" + version + "/SHA256SUMS"
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	client := &http.Client{Timeout: 20 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("fetch %s: HTTP %d", url, resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", err
	}
	return parseReleaseSHA256SUMS(data, asset)
}

func (s *Server) handleNodeUpgrade(w http.ResponseWriter, r *http.Request) {
	node, err := s.nodeByID(r)
	if err != nil {
		writeErr(w, http.StatusNotFound, "node not found")
		return
	}
	if !node.Enabled {
		writeErr(w, http.StatusBadRequest, "节点已禁用")
		return
	}
	target := strings.TrimSpace(s.version)
	if !model.ValidUpgradeVersion(target) {
		writeErr(w, http.StatusBadRequest, "Controller 版本不是可升级的 release 版本")
		return
	}
	st, err := s.store.GetNodeStatus(node.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if st == nil || strings.TrimSpace(st.AgentArch) == "" {
		writeErr(w, http.StatusBadRequest, "节点尚未上报架构，请先手动把该节点 Agent 升级到支持远程升级的版本")
		return
	}
	if st.LastSeen == 0 || time.Now().Unix()-st.LastSeen > 60 {
		writeErr(w, http.StatusBadRequest, "节点当前离线")
		return
	}
	arch := strings.TrimSpace(st.AgentArch)
	if arch != "amd64" && arch != "arm64" {
		writeErr(w, http.StatusBadRequest, "不支持的节点架构: "+arch)
		return
	}
	asset := "alloy-agent-linux-" + arch
	if node.IsVLESSWS() {
		asset = "alloy-agent-lite-linux-" + arch
	}
	hash, err := s.fetchReleaseSHA256(target, asset)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "获取 release 校验信息失败: "+err.Error())
		return
	}
	binaryURL := strings.TrimRight(s.releaseBase, "/") + "/" + target + "/" + asset
	up := model.UpgradeRequest{NodeID: node.ID, Version: target, URL: binaryURL, SHA256: hash}
	if err := model.SignUpgrade(s.signingPriv, &up); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	nodeCopy := *node
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
		defer cancel()
		var resp model.UpgradeResponse
		if _, err := s.nodeRequestTimeout(ctx, &nodeCopy, http.MethodPost, "/v1/upgrade", up, &resp, 6*time.Minute); err != nil {
			log.Printf("controller: upgrade node %d (%s) to %s failed: %v", nodeCopy.ID, nodeCopy.Name, target, err)
			return
		}
		log.Printf("controller: upgrade node %d (%s) to %s accepted: %s", nodeCopy.ID, nodeCopy.Name, target, resp.Message)
	}()
	s.store.AddAudit(adminFrom(r).Username, "node.upgrade", fmt.Sprintf("node %d %s -> %s", node.ID, node.Name, target))
	writeJSON(w, http.StatusAccepted, map[string]any{
		"ok": true, "accepted": true, "version": target,
		"message": fmt.Sprintf("升级指令已发送，节点将下载并重启到 %s", target),
	})
}

func (s *Server) handleDeleteNode(w http.ResponseWriter, r *http.Request) {
	n, err := s.nodeByID(r)
	if err != nil {
		writeErr(w, http.StatusNotFound, "node not found")
		return
	}
	// First disable the node and push the signed config with Disabled=true.
	// Only when the revocation is delivered do we remove the node row; if the
	// node is offline we keep it disabled so the poller (and later delete
	// retries) can still revoke it once it comes back online.
	n.Enabled = false
	if err := s.store.UpdateNode(n); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.bumpConfigVersion()
	revVersion := s.store.ConfigVersion()
	pushErr := error(nil)
	if strings.TrimSpace(n.APIURL) != "" {
		rev, err := s.buildRevocationConfig(revVersion, n.ID)
		if err != nil {
			pushErr = err
		} else {
			var pr model.PutConfigResponse
			if _, err := s.nodeRequest(r.Context(), n, http.MethodPut, "/v1/config", rev, &pr); err != nil {
				pushErr = err
			} else if !pr.Updated || pr.AppliedVersion < revVersion {
				pushErr = fmt.Errorf("revocation config not applied (updated=%v applied=%d want=%d)", pr.Updated, pr.AppliedVersion, revVersion)
			}
		}
	}
	if pushErr != nil {
		msg := "节点离线，已禁用但尚未完成撤销；节点上线后请重试删除"
		s.store.AddAudit(adminFrom(r).Username, "node.revoke_pending", fmt.Sprintf("node %d %s: %v", n.ID, n.Name, pushErr))
		writeJSON(w, http.StatusOK, map[string]any{
			"ok": true, "deleted": false, "revoked": false, "message": msg,
		})
		return
	}
	if err := s.store.DeleteNode(n.ID); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.bumpConfigVersion()
	s.store.AddAudit(adminFrom(r).Username, "node.delete", fmt.Sprintf("node %d %s", n.ID, n.Name))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "deleted": true, "revoked": true})
}

func (s *Server) handleNodeDrain(w http.ResponseWriter, r *http.Request) {
	n, err := s.nodeByID(r)
	if err != nil {
		writeErr(w, http.StatusNotFound, "node not found")
		return
	}
	var req struct {
		Drain bool `json:"drain"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad request")
		return
	}
	n.ManualDrain = req.Drain
	if err := s.store.UpdateNode(n); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.bumpConfigVersion()
	action := "node.drain"
	if !req.Drain {
		action = "node.resume"
	}
	s.store.AddAudit(adminFrom(r).Username, action, fmt.Sprintf("node %d %s", n.ID, n.Name))
	writeJSON(w, http.StatusOK, map[string]any{"node": n})
}

func (s *Server) handleNodeBundle(w http.ResponseWriter, r *http.Request) {
	node, err := s.nodeByID(r)
	if err != nil {
		writeErr(w, http.StatusNotFound, "node not found")
		return
	}
	if node.IsVLESSWS() {
		writeJSON(w, http.StatusOK, map[string]any{
			"node_type":   model.NodeTypeVlessWS,
			"static_hash": "",
			"files":       []model.StaticFile{},
			"agent_config": map[string]any{
				"node_id":             node.ID,
				"api_token":           node.APIToken,
				"listen":              "127.0.0.1:8848",
				"state_dir":           "/var/lib/alloy-lite",
				"xray_api":            "127.0.0.1:10085",
				"reconcile_interval":  "5s",
				"stats_interval":      "30s",
				"sync_interval":       "2m",
				"manage_static":       false,
				"manage_ss":           false,
				"vless_inbound_tag":   "vless-ws",
				"vless_flow":          "",
				"upgrade_binary_path": "/usr/local/bin/alloy-agent-lite",
				"upgrade_service":     "alloy-agent-lite",
				"mock":                false,
				"mock_traffic":        false,
			},
		})
		return
	}
	files, hash, err := configgen.RenderStatic(node)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"node_id":     node.ID,
		"static_hash": hash,
		"files":       files,
		"agent_config": map[string]any{
			"node_id":             node.ID,
			"api_token":           node.APIToken,
			"listen":              "127.0.0.1:8848",
			"state_dir":           "/var/lib/alloy",
			"xray_api":            "127.0.0.1:10085",
			"reconcile_interval":  "5s",
			"stats_interval":      "30s",
			"sync_interval":       "2m",
			"manage_static":       true,
			"xray_config_path":    configgen.XrayConfigPath,
			"haproxy_config_path": configgen.HaproxyConfigPath,
			"shadowtls_args_path": configgen.ShadowTLSArgsPath,
			"xray_service":        "xray",
			"haproxy_service":     "haproxy",
			"shadowtls_service":   "shadowtls",
			"upgrade_binary_path": "/usr/local/bin/alloy-agent",
			"upgrade_service":     "alloy-agent",
		},
	})
}

func (s *Server) handleListNodes(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	nvs, _, err := s.nodeViews(now)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, nvs)
}

func (s *Server) handleGetNode(w http.ResponseWriter, r *http.Request) {
	n, err := s.nodeByID(r)
	if err != nil {
		writeErr(w, http.StatusNotFound, "node not found")
		return
	}
	nvs, _, err := s.nodeViews(time.Now())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	for _, nv := range nvs {
		if nv.ID == n.ID {
			writeJSON(w, http.StatusOK, nv)
			return
		}
	}
	writeErr(w, http.StatusNotFound, "node not found")
}

// ---- users ----

type userRequest struct {
	Username   string `json:"username"`
	Remark     string `json:"remark"`
	Password   string `json:"password"`
	Enabled    *bool  `json:"enabled"`
	QuotaBytes int64  `json:"quota_bytes"`
	ResetDay   int    `json:"reset_day"`
	ExpiresAt  int64  `json:"expires_at"`
}

func validateUserReq(req *userRequest) error {
	req.Username = strings.TrimSpace(req.Username)
	if req.Username == "" {
		return fmt.Errorf("username is required")
	}
	if len(req.Username) > 64 {
		return fmt.Errorf("username too long")
	}
	if req.QuotaBytes < 0 {
		return fmt.Errorf("quota_bytes must be >= 0")
	}
	if req.ResetDay < 0 || req.ResetDay > 31 {
		return fmt.Errorf("reset_day must be 0..31")
	}
	if req.ExpiresAt < 0 {
		return fmt.Errorf("expires_at must be >= 0")
	}
	if req.Password != "" && (len(req.Password) < 8 || len(req.Password) > 128) {
		return fmt.Errorf("password length must be 8..128")
	}
	return nil
}

// rotateUserCredentials generates a fresh UUID, SS2022 user key and
// subscription token, invalidating all old subscription URLs and node
// credentials for the user.
func (s *Server) rotateUserCredentials(u *model.User) error {
	uuid := newUUIDv4()
	ssKey := base64.StdEncoding.EncodeToString(randBytes(model.SSKeyBytes))
	token := randToken(24)
	if err := s.store.RotateUserCredentials(u.ID, uuid, ssKey, token); err != nil {
		return err
	}
	u.UUID = uuid
	u.SSKey = ssKey
	u.SubToken = token
	u.SubExpiresAt = 0
	s.bumpConfigVersion()
	return nil
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	var req userRequest
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad request")
		return
	}
	if err := validateUserReq(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	password := req.Password
	generated := false
	if password == "" {
		password = randToken(9)
		generated = true
	}
	pwHash, err := hashPassword(password)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	u := &model.User{
		Username:     req.Username,
		Remark:       strings.TrimSpace(req.Remark),
		UUID:         newUUIDv4(),
		SSKey:        base64.StdEncoding.EncodeToString(randBytes(model.SSKeyBytes)),
		SubToken:     randToken(24),
		SubExpiresAt: 0,
		PasswordHash: pwHash,
		Enabled:      enabled,
		QuotaBytes:   req.QuotaBytes,
		ResetDay:     req.ResetDay,
		ExpiresAt:    req.ExpiresAt,
	}
	if _, err := s.store.CreateUser(u); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.bumpConfigVersion()
	s.store.AddAudit(adminFrom(r).Username, "user.create", fmt.Sprintf("user %d %s", u.ID, u.Username))
	resp := map[string]any{}
	if generated {
		resp["initial_password"] = password
		resp["password_generated"] = true
	}
	views, _ := s.computeUserViews(time.Now())
	for _, v := range views {
		if v.ID == u.ID {
			resp["user"] = v
			writeJSON(w, http.StatusOK, resp)
			return
		}
	}
	resp["user"] = u
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleUpdateUser(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusNotFound, "user not found")
		return
	}
	u, err := s.store.GetUser(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if u == nil {
		writeErr(w, http.StatusNotFound, "user not found")
		return
	}
	var req userRequest
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad request")
		return
	}
	if err := validateUserReq(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	u.Username = req.Username
	u.Remark = strings.TrimSpace(req.Remark)
	u.QuotaBytes = req.QuotaBytes
	u.ResetDay = req.ResetDay
	u.ExpiresAt = req.ExpiresAt
	passwordChanged := false
	if req.Password != "" {
		pwHash, err := hashPassword(req.Password)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		u.PasswordHash = pwHash
		passwordChanged = true
	}
	if req.Enabled != nil {
		u.Enabled = *req.Enabled
	}
	if err := s.store.UpdateUser(u); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if passwordChanged || !u.Enabled || (u.ExpiresAt > 0 && time.Now().Unix() > u.ExpiresAt) {
		_ = s.store.DeleteUserSessions(u.ID)
	}
	s.bumpConfigVersion()
	s.store.AddAudit(adminFrom(r).Username, "user.update", fmt.Sprintf("user %d %s", u.ID, u.Username))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

type batchUserRequest struct {
	IDs        []int64 `json:"ids"`
	Enabled    *bool   `json:"enabled"`
	QuotaBytes *int64  `json:"quota_bytes"`
	ExpiresAt  *int64  `json:"expires_at"`
}

func (s *Server) handleBatchUpdateUsers(w http.ResponseWriter, r *http.Request) {
	var req batchUserRequest
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad request")
		return
	}
	if len(req.IDs) == 0 {
		writeErr(w, http.StatusBadRequest, "ids is required")
		return
	}
	if req.Enabled == nil && req.QuotaBytes == nil && req.ExpiresAt == nil {
		writeErr(w, http.StatusBadRequest, "nothing to update")
		return
	}
	if req.QuotaBytes != nil && *req.QuotaBytes < 0 {
		writeErr(w, http.StatusBadRequest, "quota_bytes must be >= 0")
		return
	}
	if req.ExpiresAt != nil && *req.ExpiresAt < 0 {
		writeErr(w, http.StatusBadRequest, "expires_at must be >= 0")
		return
	}
	seen := map[int64]bool{}
	updated := 0
	for _, id := range req.IDs {
		if id <= 0 || seen[id] {
			continue
		}
		seen[id] = true
		u, err := s.store.GetUser(id)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if u == nil {
			continue
		}
		if req.Enabled != nil {
			u.Enabled = *req.Enabled
		}
		if req.QuotaBytes != nil {
			u.QuotaBytes = *req.QuotaBytes
		}
		if req.ExpiresAt != nil {
			u.ExpiresAt = *req.ExpiresAt
		}
		if err := s.store.UpdateUser(u); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if !u.Enabled || (u.ExpiresAt > 0 && time.Now().Unix() > u.ExpiresAt) {
			_ = s.store.DeleteUserSessions(u.ID)
		}
		updated++
	}
	if updated > 0 {
		s.bumpConfigVersion()
		s.store.AddAudit(adminFrom(r).Username, "user.batch_update", fmt.Sprintf("updated %d users", updated))
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "updated": updated})
}

func (s *Server) handleResetUserCredentials(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusNotFound, "user not found")
		return
	}
	u, err := s.store.GetUser(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if u == nil {
		writeErr(w, http.StatusNotFound, "user not found")
		return
	}
	if err := s.rotateUserCredentials(u); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.store.AddAudit(adminFrom(r).Username, "user.reset_credentials", fmt.Sprintf("user %d %s", u.ID, u.Username))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusNotFound, "user not found")
		return
	}
	_ = s.store.DeleteUserSessions(id)
	if err := s.store.DeleteUser(id); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.bumpConfigVersion()
	s.store.AddAudit(adminFrom(r).Username, "user.delete", fmt.Sprintf("user %d", id))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	views, err := s.computeUserViews(time.Now())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, views)
}

func (s *Server) handleGetUser(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusNotFound, "user not found")
		return
	}
	now := time.Now()
	views, err := s.computeUserViews(now)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	var view *model.UserView
	for i := range views {
		if views[i].ID == id {
			v := views[i]
			view = &v
			break
		}
	}
	if view == nil {
		writeErr(w, http.StatusNotFound, "user not found")
		return
	}
	loc := s.store.Timezone()
	start := time.Unix(view.CycleStart, 0).In(loc)
	byNode, err := s.userNodeUsageList(id, model.CycleKey(start), now)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"user":          view,
		"usage_by_node": byNode,
	})
}

// ---- settings / overview ----

func (s *Server) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	def := s.store.DefaultResetDay()
	tz, _ := s.store.GetSetting("timezone")
	if tz == "" {
		tz = "Asia/Shanghai"
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"default_reset_day":     def,
		"timezone":              tz,
		"version":               s.version,
		"controller_public_key": s.signingPublicKeyB64(),
	})
}

func (s *Server) handleUpdateSettings(w http.ResponseWriter, r *http.Request) {
	var req struct {
		DefaultResetDay int    `json:"default_reset_day"`
		Timezone        string `json:"timezone"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad request")
		return
	}
	if req.DefaultResetDay < 1 || req.DefaultResetDay > 31 {
		writeErr(w, http.StatusBadRequest, "default_reset_day must be 1..31")
		return
	}
	if req.Timezone == "" {
		req.Timezone = "Asia/Shanghai"
	}
	if _, err := time.LoadLocation(req.Timezone); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid timezone")
		return
	}
	if err := s.store.SetSetting("default_reset_day", strconv.Itoa(req.DefaultResetDay)); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := s.store.SetSetting("timezone", req.Timezone); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.bumpConfigVersion()
	s.store.AddAudit(adminFrom(r).Username, "settings.update", fmt.Sprintf("reset_day=%d tz=%s", req.DefaultResetDay, req.Timezone))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	nvs, views, err := s.nodeViews(now)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	online := 0
	for _, n := range nvs {
		if n.Online {
			online++
		}
	}
	active, blocked := 0, 0
	var used int64
	for _, v := range views {
		if v.Blocked {
			blocked++
		} else {
			active++
		}
		used += v.UsedBytes
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"version":                   s.version,
		"time":                      now.Unix(),
		"nodes_total":               len(nvs),
		"nodes_online":              online,
		"users_total":               len(views),
		"users_active":              active,
		"users_blocked":             blocked,
		"usage_current_cycle_bytes": used,
	})
}

func sha256BytesHex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
