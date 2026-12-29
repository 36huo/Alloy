package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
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

func TestUpgradeValidationAndSignature(t *testing.T) {
	if err := validateUpgradeURL("https://github.com/36huo/Alloy/releases/download/v1.0.0/alloy-agent-linux-amd64"); err != nil {
		t.Fatalf("github URL should be allowed: %v", err)
	}
	if err := validateUpgradeURL("https://release-assets.githubusercontent.com/foo"); err != nil {
		t.Fatalf("githubusercontent URL should be allowed: %v", err)
	}
	for _, u := range []string{"http://github.com/x", "https://evil.example.com/x", "file:///etc/passwd", "https://user@github.com/x"} {
		if err := validateUpgradeURL(u); err == nil {
			t.Fatalf("URL should be rejected: %s", u)
		}
	}
	base := model.UpgradeRequest{
		NodeID: 1, Version: "v1.2.3",
		URL:    "https://github.com/36huo/Alloy/releases/download/v1.2.3/alloy-agent-linux-amd64",
		SHA256: strings.Repeat("a", 64),
	}
	if err := validateUpgradeRequest(base, 1); err != nil {
		t.Fatalf("valid upgrade fields rejected: %v", err)
	}
	bad := base
	bad.NodeID = 2
	if err := validateUpgradeRequest(bad, 1); err == nil {
		t.Fatal("wrong node id should be rejected")
	}
	bad = base
	bad.Version = "dev"
	if err := validateUpgradeRequest(bad, 1); err == nil {
		t.Fatal("invalid version should be rejected")
	}
	bad = base
	bad.SHA256 = "zz"
	if err := validateUpgradeRequest(bad, 1); err == nil {
		t.Fatal("invalid sha should be rejected")
	}
	// HTTP handler must reject unsigned and wrong-node signed instructions.
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.StateDir = t.TempDir()
	cfg.APIToken = "token-123456"
	cfg.NodeID = 1
	cfg.ControllerPublicKey = model.EncodePublicKey(pub)
	a, err := NewWithBackend(cfg, xrayapi.NewMock(false))
	if err != nil {
		t.Fatal(err)
	}
	post := func(req model.UpgradeRequest) int {
		b, _ := json.Marshal(req)
		r := httptest.NewRequest(http.MethodPost, "/v1/upgrade", bytes.NewReader(b))
		rec := httptest.NewRecorder()
		a.handleUpgrade(rec, r)
		return rec.Code
	}
	if code := post(base); code != http.StatusForbidden {
		t.Fatalf("unsigned upgrade should be 403, got %d", code)
	}
	wrongNode := base
	wrongNode.NodeID = 2
	if err := model.SignUpgrade(priv, &wrongNode); err != nil {
		t.Fatal(err)
	}
	if code := post(wrongNode); code != http.StatusBadRequest {
		t.Fatalf("wrong-node upgrade should be 400, got %d", code)
	}
}
