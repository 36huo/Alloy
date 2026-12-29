package model

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func TestSignVerifyConfig(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	payload := ConfigPayload{
		Version:  3,
		Settings: ConfigSettings{DefaultResetDay: 1, Timezone: "UTC"},
		Users:    []ConfigUser{{ID: 1, Username: "a", UUID: "u", SSKey: "k", Enabled: true}},
	}
	sc, err := SignConfig(priv, payload)
	if err != nil {
		t.Fatal(err)
	}
	got, err := VerifyConfig(pub, sc)
	if err != nil {
		t.Fatal(err)
	}
	if got.Version != 3 || len(got.Users) != 1 || got.Users[0].Username != "a" {
		t.Fatalf("unexpected payload %+v", got)
	}
	sc.Signature = "bad"
	if _, err := VerifyConfig(pub, sc); err == nil {
		t.Fatal("expected signature error")
	}
	sc2, _ := SignConfig(priv, payload)
	otherPub, _, _ := ed25519.GenerateKey(nil)
	if _, err := VerifyConfig(otherPub, sc2); err == nil {
		t.Fatal("expected wrong key error")
	}
	// public key encoding round-trip
	if k, err := DecodePublicKey(EncodePublicKey(pub)); err != nil || string(k) != string(pub) {
		t.Fatal("public key encoding failed")
	}
}

func TestSignVerifyStatic(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	req := StaticRequest{
		Version: 7,
		Hash:    "hash1",
		Files:   []StaticFile{{Path: "/a", Content: "x", Mode: "0644"}},
	}
	if err := SignStatic(priv, &req); err != nil {
		t.Fatal(err)
	}
	if err := VerifyStatic(pub, req); err != nil {
		t.Fatalf("valid static request rejected: %v", err)
	}
	// Tampered path/content/version/hash must invalidate signature.
	bad := req
	bad.Files = append([]StaticFile(nil), req.Files...)
	bad.Files[0].Path = "/etc/passwd"
	if err := VerifyStatic(pub, bad); err == nil {
		t.Fatal("expected tampered path signature failure")
	}
	bad = req
	bad.Version = 8
	if err := VerifyStatic(pub, bad); err == nil {
		t.Fatal("expected tampered version signature failure")
	}
	bad = req
	bad.Signature = ""
	if err := VerifyStatic(pub, bad); err == nil {
		t.Fatal("expected missing signature failure")
	}
	otherPub, _, _ := ed25519.GenerateKey(nil)
	if err := VerifyStatic(otherPub, req); err == nil {
		t.Fatal("expected wrong key failure")
	}
}

func TestStaticAndConfigSignaturesDomainSeparated(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	// A valid static signature must not verify as a config envelope.
	sreq := StaticRequest{
		Version: 5,
		Hash:    "h",
		Files:   []StaticFile{{Path: "/a", Content: "x", Mode: "0644"}},
	}
	if err := SignStatic(priv, &sreq); err != nil {
		t.Fatal(err)
	}
	staticBytes, err := staticPayloadBytes(sreq)
	if err != nil {
		t.Fatal(err)
	}
	confused := SignedConfig{
		Version:   sreq.Version,
		Algorithm: "ed25519",
		Payload:   staticBytes,
		Signature: sreq.Signature,
	}
	if _, err := VerifyConfig(pub, confused); err == nil {
		t.Fatal("static signature must not verify as config")
	}
	// A valid config signature must not verify as a static request.
	payload := ConfigPayload{
		Version:  6,
		Settings: ConfigSettings{DefaultResetDay: 1, Timezone: "UTC"},
	}
	sc, err := SignConfig(priv, payload)
	if err != nil {
		t.Fatal(err)
	}
	badStatic := StaticRequest{
		Version:   sc.Version,
		Hash:      "h",
		Files:     []StaticFile{{Path: "/a", Content: "x", Mode: "0644"}},
		Algorithm: "ed25519",
		Signature: sc.Signature,
	}
	if err := VerifyStatic(pub, badStatic); err == nil {
		t.Fatal("config signature must not verify as static")
	}
	// Legacy cached config (undomained signature) is accepted only by the
	// explicit migration verifier, not by VerifyConfig.
	raw, _ := json.Marshal(payload)
	legacy := SignedConfig{
		Version:   payload.Version,
		Algorithm: "ed25519",
		Payload:   raw,
		Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, raw)),
	}
	if _, err := VerifyConfig(pub, legacy); err == nil {
		t.Fatal("legacy undomained signature should fail VerifyConfig")
	}
	if p, err := VerifyConfigLegacy(pub, legacy); err != nil || p.Version != payload.Version {
		t.Fatalf("legacy cached config rejected: %v", err)
	}
}

func TestSignVerifySyncRequest(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"node_id":2,"ledger":[]}`)
	sig, err := SignSyncRequest(priv, 2, body)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifySyncRequest(pub, 2, body, sig); err != nil {
		t.Fatalf("valid sync signature rejected: %v", err)
	}
	if err := VerifySyncRequest(pub, 3, body, sig); err == nil {
		t.Fatal("sync signature bound to node id should reject another id")
	}
	if err := VerifySyncRequest(pub, 2, []byte(`{"node_id":2,"ledger":[1]}`), sig); err == nil {
		t.Fatal("tampered sync body should fail")
	}
	if err := VerifySyncRequest(pub, 2, body, ""); err == nil {
		t.Fatal("missing sync signature should fail")
	}
	otherPub, _, _ := ed25519.GenerateKey(nil)
	if err := VerifySyncRequest(otherPub, 2, body, sig); err == nil {
		t.Fatal("wrong sync public key should fail")
	}
	// Static signature content must not be usable as a sync signature.
	req := StaticRequest{Version: 1, Hash: "h", Files: []StaticFile{{Path: "/a", Content: "x", Mode: "0644"}}}
	if err := SignStatic(priv, &req); err != nil {
		t.Fatal(err)
	}
	if err := VerifySyncRequest(pub, 1, body, req.Signature); err == nil {
		t.Fatal("static signature must not verify as sync signature")
	}
}

func TestSignVerifySyncResponse(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"node_id":2,"ledger":[]}`)
	sig, err := SignSyncResponse(priv, 2, body)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifySyncResponse(pub, 2, body, sig); err != nil {
		t.Fatalf("valid sync response rejected: %v", err)
	}
	if err := VerifySyncResponse(pub, 2, []byte(`{"node_id":2,"ledger":[1]}`), sig); err == nil {
		t.Fatal("tampered sync response should fail")
	}
	if err := VerifySyncResponse(pub, 3, body, sig); err == nil {
		t.Fatal("wrong responder id should fail")
	}
	reqSig, _ := SignSyncRequest(priv, 2, body)
	if err := VerifySyncResponse(pub, 2, body, reqSig); err == nil {
		t.Fatal("sync request signature must not verify as response")
	}
}

func TestSignVerifyUpgrade(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	req := UpgradeRequest{
		NodeID: 3, Version: "v9.9.9",
		URL:    "https://github.com/36huo/Alloy/releases/download/v9.9.9/alloy-agent-linux-amd64",
		SHA256: strings.Repeat("a", 64),
	}
	if err := SignUpgrade(priv, &req); err != nil {
		t.Fatal(err)
	}
	if err := VerifyUpgrade(pub, req); err != nil {
		t.Fatalf("valid upgrade rejected: %v", err)
	}
	bad := req
	bad.URL = "https://evil.example.com/agent"
	if err := VerifyUpgrade(pub, bad); err == nil {
		t.Fatal("tampered upgrade URL should fail")
	}
	bad = req
	bad.NodeID = 4
	if err := VerifyUpgrade(pub, bad); err == nil {
		t.Fatal("tampered node id should fail")
	}
	bad = req
	bad.Signature = ""
	if err := VerifyUpgrade(pub, bad); err == nil {
		t.Fatal("missing upgrade signature should fail")
	}
	otherPub, _, _ := ed25519.GenerateKey(nil)
	if err := VerifyUpgrade(otherPub, req); err == nil {
		t.Fatal("wrong controller key should fail")
	}
}
