package controller

import (
	"alloy/internal/configgen"
	"alloy/internal/model"
)

func (s *Server) agentConfigForNode(node *model.Node) map[string]any {
	return map[string]any{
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
		"mock":                false,
		"mock_traffic":        false,
	}
}
