package model

import (
	"encoding/json"
	"strconv"
	"strings"
)

// HuggingFaceDomains are routed DIRECT in default client templates and blocked
// on the Xray server as a last-resort traffic guard.
var HuggingFaceDomains = []string{"huggingface.co", "hf.co", "hf-mirror.com", "xethub.com"}

const (
	NodeTypeFull    = "full"
	NodeTypeVlessWS = "vless_ws"

	RealityInboundTag = "vless-reality"
	SSInboundTag      = "ss-in"
	SSMethod          = "2022-blake3-aes-128-gcm"
	SSKeyBytes        = 16
	BootstrapEmail    = "bootstrap@alloy"
)

type Node struct {
	ID                   int64            `json:"id"`
	NodeType             string           `json:"node_type"`
	Name                 string           `json:"name"`
	PublicHost           string           `json:"public_host"`
	PublicPort           int              `json:"public_port"`
	RealitySNI           string           `json:"reality_sni"`
	RealityTarget        string           `json:"reality_target"`
	RealityPrivateKey    string           `json:"reality_private_key"`
	RealityPublicKey     string           `json:"reality_public_key"`
	RealityShortID       string           `json:"reality_short_id"`
	ShadowTLSSNI         string           `json:"shadowtls_sni"`
	ShadowTLSTarget      string           `json:"shadowtls_target"`
	ShadowTLSPassword    string           `json:"shadowtls_password"`
	ShadowTLSPort        int              `json:"shadowtls_port"`
	XrayRealityPort      int              `json:"xray_reality_port"`
	XraySSPort           int              `json:"xray_ss_port"`
	XrayAPIPort          int              `json:"xray_api_port"`
	SSMethod             string           `json:"ss_method"`
	SSServerPSK          string           `json:"ss_server_psk"`
	FallbackTarget       string           `json:"fallback_target"`
	ExtraSNIRoutes       []SNIRoute       `json:"extra_sni_routes,omitempty"`
	XrayCustomRules      []map[string]any `json:"xray_custom_rules,omitempty"`
	ResetDay             int              `json:"reset_day"`
	Enabled              bool             `json:"enabled"`
	StaticHash           string           `json:"static_hash"`
	APIURL               string           `json:"api_url"`
	APIToken             string           `json:"-"`
	SyncPublicKey        string           `json:"sync_public_key,omitempty"`
	ProviderQuotaBytes   int64            `json:"provider_quota_bytes"`
	ProviderResetDay     int              `json:"provider_reset_day"`
	ProviderResetTime    string           `json:"provider_reset_time"`
	ProviderCountMode    string           `json:"provider_count_mode"`
	ProviderDrainPercent int              `json:"provider_drain_percent"`
	UserBillingFactor    int              `json:"user_billing_factor"`
	ManualDrain          bool             `json:"manual_drain"`
	WSPath               string           `json:"ws_path,omitempty"`
	WSHost               string           `json:"ws_host,omitempty"`
	TLSSNI               string           `json:"tls_sni,omitempty"`
	SubStatusEmoji       string           `json:"-"`
	CreatedAt            int64            `json:"created_at"`
	UpdatedAt            int64            `json:"updated_at"`
}

func (n Node) EffectiveNodeType() string {
	if strings.TrimSpace(n.NodeType) == "" {
		return NodeTypeFull
	}
	return strings.ToLower(strings.TrimSpace(n.NodeType))
}

func (n Node) IsVLESSWS() bool { return n.EffectiveNodeType() == NodeTypeVlessWS }

// SubscriptionSNI returns the TLS SNI used in client subscriptions.
func (n Node) SubscriptionSNI() string {
	if n.IsVLESSWS() {
		if strings.TrimSpace(n.TLSSNI) != "" {
			return strings.TrimSpace(n.TLSSNI)
		}
		return n.PublicHost
	}
	return n.RealitySNI
}

// SubscriptionWSPath returns the WebSocket path with a sane default.
func (n Node) SubscriptionWSPath() string {
	p := strings.TrimSpace(n.WSPath)
	if p == "" {
		return "/"
	}
	if !strings.HasPrefix(p, "/") {
		return "/" + p
	}
	return p
}

type SNIRoute struct {
	SNI    string `json:"sni"`
	Target string `json:"target"` // host:port (TCP passthrough backend)
}

type NodePolicy struct {
	Disabled             bool   `json:"disabled,omitempty"`
	ProviderQuotaBytes   int64  `json:"provider_quota_bytes"`
	ProviderResetDay     int    `json:"provider_reset_day"`
	ProviderResetTime    string `json:"provider_reset_time"`
	ProviderCountMode    string `json:"provider_count_mode"`
	ProviderDrainPercent int    `json:"provider_drain_percent"`
	UserBillingFactor    int    `json:"user_billing_factor"`
	ManualDrain          bool   `json:"manual_drain"`
}

// EffectiveUserBillingFactor returns the percentage used to scale Xray user
// traffic for customer billing. 0 means auto: 200% for provider "both", 100%
// for tx/rx.
func (p NodePolicy) EffectiveUserBillingFactor() int {
	if p.UserBillingFactor > 0 {
		return p.UserBillingFactor
	}
	switch p.ProviderCountMode {
	case "tx", "rx":
		return 100
	default:
		return 200
	}
}

func (n Node) Policy() NodePolicy {
	return NodePolicy{
		Disabled:             !n.Enabled,
		ProviderQuotaBytes:   n.ProviderQuotaBytes,
		ProviderResetDay:     n.ProviderResetDay,
		ProviderResetTime:    n.ProviderResetTime,
		ProviderCountMode:    n.ProviderCountMode,
		ProviderDrainPercent: n.ProviderDrainPercent,
		UserBillingFactor:    n.UserBillingFactor,
		ManualDrain:          n.ManualDrain,
	}
}

type NodeStatus struct {
	NodeID               int64            `json:"node_id"`
	LastSeen             int64            `json:"last_seen"`
	AgentVersion         string           `json:"agent_version"`
	AgentArch            string           `json:"agent_arch,omitempty"`
	ConfigVersion        int64            `json:"config_version"`
	XrayOK               bool             `json:"xray_ok"`
	Drained              bool             `json:"drained"`
	UserCount            int              `json:"user_count"`
	Hostname             string           `json:"hostname"`
	Load1                float64          `json:"load1"`
	MemTotal             uint64           `json:"mem_total"`
	MemUsed              uint64           `json:"mem_used"`
	NICRxTotal           uint64           `json:"nic_rx_total"`
	NICTxTotal           uint64           `json:"nic_tx_total"`
	StaticHash           string           `json:"static_hash"`
	Epoch                string           `json:"epoch"`
	ProviderRX           uint64           `json:"provider_rx"`
	ProviderTX           uint64           `json:"provider_tx"`
	ProviderCounted      uint64           `json:"provider_counted"`
	ProviderQuotaBytes   int64            `json:"provider_quota_bytes"`
	ProviderDrainPercent int              `json:"provider_drain_percent"`
	Message              string           `json:"message"`
	LedgerEntries        int              `json:"ledger_entries"`
	LedgerDigest         string           `json:"ledger_digest,omitempty"`
	SyncPeers            []PeerSyncStatus `json:"sync_peers,omitempty"`
}

type PeerSyncStatus struct {
	NodeID            int64  `json:"node_id"`
	Name              string `json:"name,omitempty"`
	APIURL            string `json:"api_url,omitempty"`
	OK                bool   `json:"ok"`
	LastAttempt       int64  `json:"last_attempt"`
	LastSuccess       int64  `json:"last_success"`
	LastError         string `json:"last_error,omitempty"`
	PeerConfigVersion int64  `json:"peer_config_version"`
	PeerLedgerEntries int    `json:"peer_ledger_entries"`
	PeerLedgerDigest  string `json:"peer_ledger_digest,omitempty"`
}

type User struct {
	ID            int64  `json:"id"`
	Username      string `json:"username"`
	Remark        string `json:"remark"`
	UUID          string `json:"uuid"`
	SSKey         string `json:"ss_key"`
	SubToken      string `json:"sub_token"`
	SubExpiresAt  int64  `json:"sub_expires_at"`
	SubUAFilter   string `json:"sub_ua_filter"`
	PasswordHash  string `json:"-"`
	ClashTemplate string `json:"-"`
	SurgeTemplate string `json:"-"`
	Enabled       bool   `json:"enabled"`
	QuotaBytes    int64  `json:"quota_bytes"`
	ResetDay      int    `json:"reset_day"`
	ExpiresAt     int64  `json:"expires_at"`
	CreatedAt     int64  `json:"created_at"`
	UpdatedAt     int64  `json:"updated_at"`
}

type UserUsage struct {
	Uplink   int64 `json:"uplink"`
	Downlink int64 `json:"downlink"`
}

func (u UserUsage) Total() int64 { return u.Uplink + u.Downlink }

type UserView struct {
	User
	UsedBytes         int64  `json:"used_bytes"`
	UsedUplink        int64  `json:"used_uplink"`
	UsedDownlink      int64  `json:"used_downlink"`
	CycleStart        int64  `json:"cycle_start"`
	NextReset         int64  `json:"next_reset"`
	EffectiveResetDay int    `json:"effective_reset_day"`
	Blocked           bool   `json:"blocked"`
	BlockReason       string `json:"block_reason"`
}

type DesiredUser struct {
	UserID       int64  `json:"user_id"`
	Username     string `json:"username"`
	RealityEmail string `json:"reality_email"`
	UUID         string `json:"uuid"`
	Flow         string `json:"flow"`
	SSEmail      string `json:"ss_email"`
	SSKey        string `json:"ss_key"`
}

type StaticFile struct {
	Path    string `json:"path"`
	Content string `json:"content"`
	Mode    string `json:"mode"`
}

func RealityEmail(userID int64) string { return "u" + strconv.FormatInt(userID, 10) + "@reality" }
func SSEmail(userID int64) string      { return "u" + strconv.FormatInt(userID, 10) + "@ss" }

// ---- distributed config (leader -> nodes) ----

type ConfigSettings struct {
	DefaultResetDay int    `json:"default_reset_day"`
	Timezone        string `json:"timezone"`
}

type ConfigUser struct {
	ID         int64  `json:"id"`
	Username   string `json:"username"`
	UUID       string `json:"uuid"`
	SSKey      string `json:"ss_key"`
	Enabled    bool   `json:"enabled"`
	QuotaBytes int64  `json:"quota_bytes"`
	ResetDay   int    `json:"reset_day"`
	ExpiresAt  int64  `json:"expires_at"`
}

type ConfigNode struct {
	ID            int64      `json:"id"`
	Name          string     `json:"name"`
	APIURL        string     `json:"api_url"`
	SyncPublicKey string     `json:"sync_public_key,omitempty"`
	Policy        NodePolicy `json:"policy"`
}

type ConfigPayload struct {
	Version      int64          `json:"version"`
	RevokeNodeID int64          `json:"revoke_node_id,omitempty"`
	Settings     ConfigSettings `json:"settings"`
	Users        []ConfigUser   `json:"users"`
	Nodes        []ConfigNode   `json:"nodes"`
}

type SignedConfig struct {
	Version   int64           `json:"version"`
	Algorithm string          `json:"algorithm,omitempty"`
	Payload   json.RawMessage `json:"payload"`
	Signature string          `json:"signature,omitempty"`
}

// ---- distributed usage ledger (G-Counter CRDT) ----

type CounterEntry struct {
	OriginID int64  `json:"origin_id"`
	Epoch    string `json:"epoch"`
	UserID   int64  `json:"user_id"`
	Cycle    string `json:"cycle"`
	Protocol string `json:"protocol"`
	Uplink   uint64 `json:"uplink"`
	Downlink uint64 `json:"downlink"`
}

type UsageResponse struct {
	NodeID        int64          `json:"node_id"`
	ConfigVersion int64          `json:"config_version"`
	Ledger        []CounterEntry `json:"ledger"`
}

type SyncRequest struct {
	NodeID int64          `json:"node_id"`
	Ledger []CounterEntry `json:"ledger"`
}

type SyncResponse struct {
	NodeID        int64          `json:"node_id"`
	Ledger        []CounterEntry `json:"ledger"`
	ConfigVersion int64          `json:"config_version"`
}

type PutConfigResponse struct {
	AppliedVersion int64 `json:"applied_version"`
	Updated        bool  `json:"updated"`
}

type StaticRequest struct {
	Version   int64        `json:"version"`
	Hash      string       `json:"hash"`
	Files     []StaticFile `json:"files"`
	Algorithm string       `json:"algorithm,omitempty"`
	Signature string       `json:"signature,omitempty"`
}

type StaticResponse struct {
	Applied bool   `json:"applied"`
	Hash    string `json:"hash"`
	Message string `json:"message,omitempty"`
}

type UpgradeRequest struct {
	NodeID    int64  `json:"node_id"`
	Version   string `json:"version"`
	URL       string `json:"url"`
	SHA256    string `json:"sha256"`
	Algorithm string `json:"algorithm,omitempty"`
	Signature string `json:"signature,omitempty"`
}

type UpgradeResponse struct {
	Accepted bool   `json:"accepted"`
	Version  string `json:"version"`
	Message  string `json:"message,omitempty"`
}

type Health struct {
	NodeID               int64            `json:"node_id"`
	Version              string           `json:"version"`
	ConfigVersion        int64            `json:"config_version"`
	XrayOK               bool             `json:"xray_ok"`
	UserCount            int              `json:"user_count"`
	Hostname             string           `json:"hostname"`
	Load1                float64          `json:"load1"`
	MemTotal             uint64           `json:"mem_total"`
	MemUsed              uint64           `json:"mem_used"`
	NICRxTotal           uint64           `json:"nic_rx_total"`
	NICTxTotal           uint64           `json:"nic_tx_total"`
	StaticHash           string           `json:"static_hash"`
	SyncPublicKey        string           `json:"sync_public_key,omitempty"`
	Arch                 string           `json:"arch,omitempty"`
	ManageStatic         bool             `json:"manage_static"`
	Epoch                string           `json:"epoch"`
	Drained              bool             `json:"drained"`
	NodeQuotaCycle       string           `json:"node_quota_cycle"`
	NodeQuotaRx          uint64           `json:"node_quota_rx"`
	NodeQuotaTx          uint64           `json:"node_quota_tx"`
	ProviderCounted      uint64           `json:"provider_counted"`
	ProviderQuotaBytes   int64            `json:"provider_quota_bytes"`
	ProviderDrainPercent int              `json:"provider_drain_percent"`
	LedgerEntries        int              `json:"ledger_entries"`
	LedgerDigest         string           `json:"ledger_digest,omitempty"`
	SyncPeers            []PeerSyncStatus `json:"sync_peers,omitempty"`
	Message              string           `json:"message"`
}
