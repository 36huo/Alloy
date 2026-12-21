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
