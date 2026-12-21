package controller

import (
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"strings"

	"alloy/internal/configgen"
	"alloy/internal/model"
)

type enrollRequest struct {
	Name            string `json:"name"`
	Hostname        string `json:"hostname"`
	PublicHost      string `json:"public_host"`
	PublicPort      int    `json:"public_port"`
	RealitySNI      string `json:"reality_sni"`
	RealityTarget   string `json:"reality_target"`
	ShadowTLSSNI    string `json:"shadowtls_sni"`
	ShadowTLSTarget string `json:"shadowtls_target"`
	APIURL          string `json:"api_url"`
}

func (s *Server) agentConfigForNode(node *model.Node) map[string]any {
	secret, _ := s.store.ClusterSecret()
	return map[string]any{
		"node_id":             node.ID,
		"api_token":           node.APIToken,
		"cluster_secret":      secret,
		"listen":              "0.0.0.0:8848",
		"state_dir":           "/var/lib/alloy",
		"xray_api":            "127.0.0.1:10085",
		"reconcile_interval":  "5s",
		"stats_interval":      "30s",
		"sync_interval":       "10s",
		"manage_static":       true,
		"xray_config_path":    configgen.XrayConfigPath,
		"haproxy_config_path": configgen.HaproxyConfigPath,
		"shadowtls_args_path": configgen.ShadowTLSArgsPath,
		"xray_service":        "xray",
		"haproxy_service":     "haproxy",
		"shadowtls_service":   "shadowtls",
		"mock":                false,
		"mock_traffic":        false,
	}
}

// handleNodeEnroll lets a fresh node bootstrap itself with the cluster secret.
// The controller creates the node record and generates the node's unique api_token.
func (s *Server) handleNodeEnroll(w http.ResponseWriter, r *http.Request) {
	secret, _ := s.store.ClusterSecret()
	got := r.Header.Get("X-Alloy-Cluster-Secret")
	if secret == "" || got == "" || subtle.ConstantTimeCompare([]byte(secret), []byte(got)) != 1 {
		writeErr(w, http.StatusUnauthorized, "invalid cluster secret")
		return
	}
	var req enrollRequest
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad request")
		return
	}
	publicHost := strings.TrimSpace(req.PublicHost)
	if publicHost == "" {
		if h, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
			publicHost = h
		} else {
			publicHost = r.RemoteAddr
		}
	}
	if publicHost == "" {
		writeErr(w, http.StatusBadRequest, "public_host is required")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = strings.TrimSpace(req.Hostname)
	}
	if name == "" {
		name = "node-" + publicHost
	}
	publicPort := req.PublicPort
	if publicPort == 0 {
		publicPort = 443
	}
	realitySNI := strings.TrimSpace(req.RealitySNI)
	if realitySNI == "" {
		realitySNI = "www.microsoft.com"
	}
	shadowSNI := strings.TrimSpace(req.ShadowTLSSNI)
	if shadowSNI == "" {
		shadowSNI = "www.cloudflare.com"
	}
	realityTarget := strings.TrimSpace(req.RealityTarget)
	if realityTarget == "" {
		realityTarget = realitySNI + ":443"
	}
	shadowTarget := strings.TrimSpace(req.ShadowTLSTarget)
	if shadowTarget == "" {
		shadowTarget = shadowSNI + ":443"
	}
	apiURL := strings.TrimSpace(req.APIURL)
	if apiURL == "" {
		apiURL = "http://" + net.JoinHostPort(publicHost, "8848")
	}
	priv, pub, err := genRealityKeypair()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	n := &model.Node{
		Name:                 name,
		PublicHost:           publicHost,
		PublicPort:           publicPort,
		RealitySNI:           realitySNI,
		RealityTarget:        realityTarget,
		RealityPrivateKey:    priv,
		RealityPublicKey:     pub,
		RealityShortID:       hex.EncodeToString(randBytes(8)),
		ShadowTLSSNI:         shadowSNI,
		ShadowTLSTarget:      shadowTarget,
		ShadowTLSPassword:    randToken(24),
		ShadowTLSPort:        10444,
		XrayRealityPort:      10443,
		XraySSPort:           10001,
		XrayAPIPort:          10085,
		SSMethod:             model.SSMethod,
		SSServerPSK:          base64.StdEncoding.EncodeToString(randBytes(model.SSKeyBytes)),
		Enabled:              true,
		APIURL:               apiURL,
		APIToken:             randToken(32),
		ProviderResetTime:    "00:00",
		ProviderCountMode:    "both",
		ProviderDrainPercent: 90,
	}
	if err := normalizeNodePolicy(&nodeRequest{
		APIURL: apiURL, ProviderResetTime: n.ProviderResetTime,
		ProviderCountMode: n.ProviderCountMode, ProviderDrainPercent: n.ProviderDrainPercent,
	}); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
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
	s.store.AddAudit("enroll", "node.enroll", fmt.Sprintf("node %d %s", n.ID, n.Name))
	writeJSON(w, http.StatusOK, map[string]any{
		"node":         n,
		"token":        n.APIToken,
		"agent_config": s.agentConfigForNode(n),
	})
}
