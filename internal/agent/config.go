package agent

import (
	"encoding/json"
	"fmt"
	"os"
	"time"

	"alloy/internal/model"
)

type Config struct {
	NodeID              int64         `json:"node_id"`
	APIToken            string        `json:"api_token"`
	ClusterSecret       string        `json:"cluster_secret"`
	ControllerPublicKey string        `json:"controller_public_key,omitempty"`
	Listen              string        `json:"listen"`
	StateDir            string        `json:"state_dir"`
	XrayAPI             string        `json:"xray_api"`
	ReconcileInterval   time.Duration `json:"-"`
	StatsInterval       time.Duration `json:"-"`
	SyncInterval        time.Duration `json:"-"`
	ManageStatic        bool          `json:"manage_static"`
	XrayConfigPath      string        `json:"xray_config_path"`
	HaproxyConfigPath   string        `json:"haproxy_config_path"`
	ShadowTLSArgsPath   string        `json:"shadowtls_args_path"`
	XrayService         string        `json:"xray_service"`
	HaproxyService      string        `json:"haproxy_service"`
	ShadowTLSService    string        `json:"shadowtls_service"`
	Mock                bool          `json:"mock"`
	MockTraffic         bool          `json:"mock_traffic"`
	VlessInboundTag     string        `json:"vless_inbound_tag"`
	VlessFlow           string        `json:"vless_flow"`
	ManageSS            bool          `json:"manage_ss"`
	UpgradeBinaryPath   string        `json:"upgrade_binary_path,omitempty"`
	UpgradeService      string        `json:"upgrade_service,omitempty"`
	Version             string        `json:"-"`
}

type fileConfig struct {
	NodeID              int64   `json:"node_id"`
	APIToken            string  `json:"api_token"`
	ClusterSecret       string  `json:"cluster_secret"`
	ControllerPublicKey string  `json:"controller_public_key"`
	Listen              string  `json:"listen"`
	StateDir            string  `json:"state_dir"`
	XrayAPI             string  `json:"xray_api"`
	ReconcileInterval   string  `json:"reconcile_interval"`
	StatsInterval       string  `json:"stats_interval"`
	SyncInterval        string  `json:"sync_interval"`
	ManageStatic        bool    `json:"manage_static"`
	XrayConfigPath      string  `json:"xray_config_path"`
	HaproxyConfigPath   string  `json:"haproxy_config_path"`
	ShadowTLSArgsPath   string  `json:"shadowtls_args_path"`
	XrayService         string  `json:"xray_service"`
	HaproxyService      string  `json:"haproxy_service"`
	ShadowTLSService    string  `json:"shadowtls_service"`
	Mock                bool    `json:"mock"`
	MockTraffic         bool    `json:"mock_traffic"`
	VlessInboundTag     *string `json:"vless_inbound_tag"`
	VlessFlow           *string `json:"vless_flow"`
	ManageSS            *bool   `json:"manage_ss"`
	UpgradeBinaryPath   string  `json:"upgrade_binary_path"`
	UpgradeService      string  `json:"upgrade_service"`
}

func DefaultConfig() Config {
	return Config{
		Listen:            "127.0.0.1:8848",
		StateDir:          "/var/lib/alloy",
		XrayAPI:           "127.0.0.1:10085",
		ReconcileInterval: 5 * time.Second,
		StatsInterval:     30 * time.Second,
		SyncInterval:      2 * time.Minute,
		XrayConfigPath:    "/usr/local/etc/xray/config.json",
		HaproxyConfigPath: "/etc/haproxy/haproxy.cfg",
		ShadowTLSArgsPath: "/etc/alloy/shadowtls.args",
		XrayService:       "xray",
		HaproxyService:    "haproxy",
		ShadowTLSService:  "shadowtls",
		VlessInboundTag:   model.RealityInboundTag,
		VlessFlow:         "xtls-rprx-vision",
		ManageSS:          true,
	}
}

// DefaultLiteConfig is the default configuration for alloy-agent-lite, which
// only manages a VLESS inbound (e.g. VLESS + WebSocket + TLS behind nginx) and
// never touches HAProxy, Caddy, ShadowTLS or generated Xray configs.
func DefaultLiteConfig() Config {
	cfg := DefaultConfig()
	cfg.Listen = "127.0.0.1:8848"
	cfg.StateDir = "/var/lib/alloy-lite"
	cfg.ManageStatic = false
	cfg.ManageSS = false
	cfg.VlessInboundTag = "vless-ws"
	cfg.VlessFlow = ""
	return cfg
}

func LoadConfig(path string) (Config, error) {
	return LoadConfigWithDefaults(path, DefaultConfig())
}

func LoadConfigWithDefaults(path string, cfg Config) (Config, error) {
	if path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return cfg, err
		}
		var fc fileConfig
		if err := json.Unmarshal(b, &fc); err != nil {
			return cfg, fmt.Errorf("parse config: %w", err)
		}
		cfg.NodeID = fc.NodeID
		if fc.APIToken != "" {
			cfg.APIToken = fc.APIToken
		}
		if fc.ClusterSecret != "" {
			cfg.ClusterSecret = fc.ClusterSecret
		}
		if fc.ControllerPublicKey != "" {
			cfg.ControllerPublicKey = fc.ControllerPublicKey
		}
		if fc.Listen != "" {
			cfg.Listen = fc.Listen
		}
		if fc.StateDir != "" {
			cfg.StateDir = fc.StateDir
		}
		if fc.XrayAPI != "" {
			cfg.XrayAPI = fc.XrayAPI
		}
		if fc.ReconcileInterval != "" {
			d, err := time.ParseDuration(fc.ReconcileInterval)
			if err != nil {
				return cfg, fmt.Errorf("reconcile_interval: %w", err)
			}
			cfg.ReconcileInterval = d
		}
		if fc.StatsInterval != "" {
			d, err := time.ParseDuration(fc.StatsInterval)
			if err != nil {
				return cfg, fmt.Errorf("stats_interval: %w", err)
			}
			cfg.StatsInterval = d
		}
		if fc.SyncInterval != "" {
			d, err := time.ParseDuration(fc.SyncInterval)
			if err != nil {
				return cfg, fmt.Errorf("sync_interval: %w", err)
			}
			cfg.SyncInterval = d
		}
		cfg.ManageStatic = fc.ManageStatic
		if fc.XrayConfigPath != "" {
			cfg.XrayConfigPath = fc.XrayConfigPath
		}
		if fc.HaproxyConfigPath != "" {
			cfg.HaproxyConfigPath = fc.HaproxyConfigPath
		}
		if fc.ShadowTLSArgsPath != "" {
			cfg.ShadowTLSArgsPath = fc.ShadowTLSArgsPath
		}
		if fc.XrayService != "" {
			cfg.XrayService = fc.XrayService
		}
		if fc.HaproxyService != "" {
			cfg.HaproxyService = fc.HaproxyService
		}
		if fc.ShadowTLSService != "" {
			cfg.ShadowTLSService = fc.ShadowTLSService
		}
		cfg.Mock = fc.Mock
		cfg.MockTraffic = fc.MockTraffic
		if fc.VlessInboundTag != nil {
			cfg.VlessInboundTag = *fc.VlessInboundTag
		}
		if fc.VlessFlow != nil {
			cfg.VlessFlow = *fc.VlessFlow
		}
		if fc.ManageSS != nil {
			cfg.ManageSS = *fc.ManageSS
		}
		if fc.UpgradeBinaryPath != "" {
			cfg.UpgradeBinaryPath = fc.UpgradeBinaryPath
		}
		if fc.UpgradeService != "" {
			cfg.UpgradeService = fc.UpgradeService
		}
	}
	if cfg.ReconcileInterval < time.Second {
		cfg.ReconcileInterval = time.Second
	}
	if cfg.StatsInterval < time.Second {
		cfg.StatsInterval = time.Second
	}
	if cfg.SyncInterval < time.Second {
		cfg.SyncInterval = time.Second
	}
	return cfg, nil
}

func (c *Config) Validate() error {
	if c.APIToken == "" {
		return fmt.Errorf("api_token is required")
	}
	if c.Listen == "" {
		return fmt.Errorf("listen is required")
	}
	// NodeID may be empty when the node waits for the Controller to connect and
	// assign it. APIToken is generated locally at install time; the Controller
	// learns it via the authenticated health response.
	return nil
}
