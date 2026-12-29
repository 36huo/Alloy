package model

import (
	"crypto/ed25519"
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
