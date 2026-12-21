package model

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"
)

const configMACPrefix = "alloy-config-v1|"

func ConfigMAC(secret string, version int64, payload []byte) string {
	h := hmac.New(sha256.New, []byte(secret))
	h.Write([]byte(fmt.Sprintf("%s%d|", configMACPrefix, version)))
	h.Write(payload)
	return hex.EncodeToString(h.Sum(nil))
}

// SignConfig builds a versioned, HMAC-signed config envelope.
func SignConfig(secret string, payload ConfigPayload) (SignedConfig, error) {
	b, err := json.Marshal(payload)
	if err != nil {
		return SignedConfig{}, err
	}
	sc := SignedConfig{Version: payload.Version, Payload: b}
	sc.MAC = ConfigMAC(secret, sc.Version, b)
	return sc, nil
}

// VerifyConfig checks the signature and returns the decoded payload.
func VerifyConfig(secret string, sc SignedConfig) (*ConfigPayload, error) {
	if secret == "" || sc.MAC == "" || len(sc.Payload) == 0 {
		return nil, fmt.Errorf("invalid config envelope")
	}
	want := ConfigMAC(secret, sc.Version, sc.Payload)
	if subtle.ConstantTimeCompare([]byte(want), []byte(sc.MAC)) != 1 {
		return nil, fmt.Errorf("config signature mismatch")
	}
	var p ConfigPayload
	if err := json.Unmarshal(sc.Payload, &p); err != nil {
		return nil, err
	}
	if p.Version != sc.Version {
		return nil, fmt.Errorf("config version mismatch")
	}
	return &p, nil
}

// SignBytes is a helper for unit tests and callers that already have payload bytes.
func SignBytes(secret string, version int64, payload []byte) SignedConfig {
	return SignedConfig{Version: version, Payload: payload, MAC: ConfigMAC(secret, version, payload)}
}

var _ = time.Now
