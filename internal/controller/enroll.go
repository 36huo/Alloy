package controller

import (
	"alloy/internal/configgen"
	"alloy/internal/model"
)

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
