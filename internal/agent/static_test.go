package agent

import (
	"context"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"testing"

	"alloy/internal/configgen"
	"alloy/internal/model"
	"alloy/internal/xrayapi"
)

func TestVerifyStaticRequestSecurity(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.StateDir = t.TempDir()
	cfg.APIToken = "token-123456"
	cfg.ClusterSecret = "secret-123456"
	cfg.NodeID = 1
	cfg.ControllerPublicKey = model.EncodePublicKey(pub)
	cfg.ManageStatic = true
	cfg.XrayConfigPath = filepath.Join(t.TempDir(), "xray.json")
	cfg.HaproxyConfigPath = filepath.Join(t.TempDir(), "haproxy.cfg")
	cfg.ShadowTLSArgsPath = filepath.Join(t.TempDir(), "shadowtls.args")
	cfg.XrayService = ""
	cfg.HaproxyService = ""
	cfg.ShadowTLSService = ""
	a, err := NewWithBackend(cfg, xrayapi.NewMock(false))
	if err != nil {
		t.Fatal(err)
	}
	validFiles := []model.StaticFile{
		{Path: configgen.XrayConfigPath, Content: "{}", Mode: "0600"},
		{Path: configgen.HaproxyConfigPath, Content: "cfg", Mode: "0644"},
		{Path: configgen.ShadowTLSArgsPath, Content: "args", Mode: "0600"},
		{Path: configgen.HaproxyMapPath, Content: "map", Mode: "0644"},
	}
	hash := configgen.HashFiles(validFiles)
	req := model.StaticRequest{Version: 1, Hash: hash, Files: validFiles}
	if err := model.SignStatic(priv, &req); err != nil {
		t.Fatal(err)
	}
	if err := a.verifyStaticRequest(req); err != nil {
		t.Fatalf("valid signed static request rejected: %v", err)
	}
	// Unsigned request (attacker with api_token only) must be rejected.
	unsigned := req
	unsigned.Signature = ""
	if err := a.verifyStaticRequest(unsigned); err == nil {
		t.Fatal("unsigned static request should be rejected")
	}
	// Arbitrary path, even if signed, must be rejected.
	badFiles := append([]model.StaticFile(nil), validFiles...)
	badFiles[0].Path = "/etc/cron.d/pwn"
	bad := model.StaticRequest{Version: 1, Hash: configgen.HashFiles(badFiles), Files: badFiles}
	if err := model.SignStatic(priv, &bad); err != nil {
		t.Fatal(err)
	}
	if err := a.verifyStaticRequest(bad); err == nil {
		t.Fatal("arbitrary static path should be rejected")
	}
	if err := a.applyStatic(context.Background(), badFiles, configgen.HashFiles(badFiles), 1); err == nil {
		t.Fatal("applyStatic should reject arbitrary path")
	}
	if _, err := os.Stat("/etc/cron.d/pwn"); err == nil {
		t.Fatal("arbitrary path was written")
	}
	// Path traversal / non-whitelisted path via localPath must be blocked too.
	if got := a.localPath("/etc/passwd"); got != "" {
		t.Fatalf("localPath allowed unexpected path: %q", got)
	}
	// Mode and hash checks.
	badMode := append([]model.StaticFile(nil), validFiles...)
	badMode[0].Mode = "0777"
	if err := validateStaticFiles(badMode); err == nil {
		t.Fatal("unexpected mode should be rejected")
	}
	reqBadHash := req
	reqBadHash.Hash = "deadbeef"
	if err := a.verifyStaticRequest(reqBadHash); err == nil {
		t.Fatal("hash mismatch should be rejected")
	}
	// Stale static version rejected.
	a.st.StaticVersion = 5
	stale := req
	if err := model.SignStatic(priv, &stale); err != nil {
		t.Fatal(err)
	}
	stale.Version = 4
	if err := model.SignStatic(priv, &stale); err != nil {
		t.Fatal(err)
	}
	if err := a.verifyStaticRequest(stale); err == nil {
		t.Fatal("stale static version should be rejected")
	}
}

func TestAcceptSignedConfigRollsBackOnPersistFailure(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	stateDir := t.TempDir()
	cfg := DefaultConfig()
	cfg.StateDir = stateDir
	cfg.APIToken = "token-123456"
	cfg.ClusterSecret = "secret-123456"
	cfg.NodeID = 1
	cfg.ControllerPublicKey = model.EncodePublicKey(pub)
	a, err := NewWithBackend(cfg, xrayapi.NewMock(false))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(stateDir, 0555); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(stateDir, 0755)
	payload := model.ConfigPayload{
		Version:  2,
		Settings: model.ConfigSettings{DefaultResetDay: 1, Timezone: "UTC"},
		Users:    []model.ConfigUser{{ID: 1, Username: "u1", UUID: "uuid-1", SSKey: "ss-key", Enabled: true}},
		Nodes:    []model.ConfigNode{{ID: 1}},
	}
	sc, err := model.SignConfig(priv, payload)
	if err != nil {
		t.Fatal(err)
	}
	updated, err := a.acceptSignedConfig(sc)
	if err == nil || updated {
		t.Fatalf("expected persist failure, updated=%v err=%v", updated, err)
	}
	a.mu.Lock()
	curCfg := a.cfgPayload
	curOwned := a.ownedConfig
	a.mu.Unlock()
	if curCfg != nil || curOwned != nil {
		t.Fatalf("config was not rolled back after persist failure: %+v", curCfg)
	}
}

func TestRevocationConfigNodeBinding(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.StateDir = t.TempDir()
	cfg.APIToken = "token-123456"
	cfg.ClusterSecret = "secret-123456"
	cfg.NodeID = 1
	cfg.ControllerPublicKey = model.EncodePublicKey(pub)
	a, err := NewWithBackend(cfg, xrayapi.NewMock(false))
	if err != nil {
		t.Fatal(err)
	}
	mk := func(version, revokeID int64) model.SignedConfig {
		payload := model.ConfigPayload{
			Version:      version,
			RevokeNodeID: revokeID,
			Settings:     model.ConfigSettings{DefaultResetDay: 1, Timezone: "UTC"},
			Users:        []model.ConfigUser{},
			Nodes:        []model.ConfigNode{},
		}
		sc, err := model.SignConfig(priv, payload)
		if err != nil {
			t.Fatal(err)
		}
		return sc
	}
	// Revocation for another node must be rejected.
	if updated, err := a.acceptSignedConfig(mk(2, 99)); err == nil || updated {
		t.Fatalf("revocation for another node should be rejected: updated=%v err=%v", updated, err)
	}
	if a.cfgPayload != nil {
		t.Fatal("rejected revocation must not change config")
	}
	// Revocation for this node is accepted.
	if updated, err := a.acceptSignedConfig(mk(2, 1)); err != nil || !updated {
		t.Fatalf("own revocation rejected: updated=%v err=%v", updated, err)
	}
	if !a.selfInactive() {
		t.Fatal("node should be inactive after own revocation config")
	}
}
