package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"

	"alloy/internal/model"
)

type NICCounter struct {
	Rx uint64 `json:"rx"`
	Tx uint64 `json:"tx"`
}

type persistedState struct {
	NodeID              int64                      `json:"node_id,omitempty"`
	ControllerPublicKey string                     `json:"controller_public_key,omitempty"`
	Epoch               string                     `json:"epoch"`
	Config              *model.SignedConfig        `json:"config,omitempty"`
	Ledger              []model.CounterEntry       `json:"ledger,omitempty"`
	LastStats           map[string]model.UserUsage `json:"last_stats,omitempty"`
	StatsInit           bool                       `json:"stats_init"`
	LastUptime          uint32                     `json:"last_uptime"`
	LastNIC             *NICCounter                `json:"last_nic,omitempty"`
	NodeQuotaCycle      string                     `json:"node_quota_cycle,omitempty"`
	NodeQuotaRx         uint64                     `json:"node_quota_rx,omitempty"`
	NodeQuotaTx         uint64                     `json:"node_quota_tx,omitempty"`
	Draining            bool                       `json:"draining,omitempty"`
	StaticHash          string                     `json:"static_hash,omitempty"`
	StaticVersion       int64                      `json:"static_version,omitempty"`
	SyncKeySeed         string                     `json:"sync_key_seed,omitempty"`
	AppliedUsers        map[string]string          `json:"applied_users,omitempty"`
}

func (p *persistedState) normalize() {
	if p.LastStats == nil {
		p.LastStats = map[string]model.UserUsage{}
	}
	if p.AppliedUsers == nil {
		p.AppliedUsers = map[string]string{}
	}
}

func loadState(dir string) (*persistedState, error) {
	path := filepath.Join(dir, "agent-state.json")
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return &persistedState{LastStats: map[string]model.UserUsage{}}, nil
	}
	if err != nil {
		return nil, err
	}
	var st persistedState
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, err
	}
	st.normalize()
	return &st, nil
}

func writeStateBytes(dir string, b []byte) error {
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	path := filepath.Join(dir, "agent-state.json")
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

var _ = sync.Mutex{}
