package model

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
)

const (
	configAlgorithm = "ed25519"
	staticAlgorithm = "ed25519"
)

// SignConfig signs a versioned config payload with the controller's Ed25519 private key.
func SignConfig(priv ed25519.PrivateKey, payload ConfigPayload) (SignedConfig, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return SignedConfig{}, fmt.Errorf("invalid controller private key")
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return SignedConfig{}, err
	}
	sig := ed25519.Sign(priv, b)
	return SignedConfig{
		Version:   payload.Version,
		Algorithm: configAlgorithm,
		Payload:   b,
		Signature: base64.StdEncoding.EncodeToString(sig),
	}, nil
}

// VerifyConfig verifies an Ed25519-signed config envelope and returns the decoded payload.
func VerifyConfig(pub ed25519.PublicKey, sc SignedConfig) (*ConfigPayload, error) {
	if len(pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid controller public key")
	}
	if sc.Signature == "" || len(sc.Payload) == 0 {
		return nil, fmt.Errorf("invalid config envelope")
	}
	if sc.Algorithm != "" && sc.Algorithm != configAlgorithm {
		return nil, fmt.Errorf("unsupported config signature algorithm %q", sc.Algorithm)
	}
	sig, err := base64.StdEncoding.DecodeString(sc.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, fmt.Errorf("invalid config signature encoding")
	}
	if !ed25519.Verify(pub, sc.Payload, sig) {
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

func EncodePublicKey(pub ed25519.PublicKey) string {
	return base64.StdEncoding.EncodeToString(pub)
}

func DecodePublicKey(s string) (ed25519.PublicKey, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid controller public key")
	}
	return ed25519.PublicKey(b), nil
}

type staticPayload struct {
	Version int64        `json:"version"`
	Hash    string       `json:"hash"`
	Files   []StaticFile `json:"files"`
}

func staticPayloadBytes(req StaticRequest) ([]byte, error) {
	return json.Marshal(staticPayload{Version: req.Version, Hash: req.Hash, Files: req.Files})
}

// SignStatic signs a static config push with the controller's Ed25519 key.
func SignStatic(priv ed25519.PrivateKey, req *StaticRequest) error {
	if len(priv) != ed25519.PrivateKeySize {
		return fmt.Errorf("invalid controller private key")
	}
	b, err := staticPayloadBytes(*req)
	if err != nil {
		return err
	}
	req.Algorithm = staticAlgorithm
	req.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, b))
	return nil
}

// VerifyStatic verifies the Ed25519 signature on a static config push.
func VerifyStatic(pub ed25519.PublicKey, req StaticRequest) error {
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("invalid controller public key")
	}
	if req.Signature == "" {
		return fmt.Errorf("missing static signature")
	}
	if req.Algorithm != "" && req.Algorithm != staticAlgorithm {
		return fmt.Errorf("unsupported static signature algorithm %q", req.Algorithm)
	}
	sig, err := base64.StdEncoding.DecodeString(req.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("invalid static signature encoding")
	}
	b, err := staticPayloadBytes(req)
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, b, sig) {
		return fmt.Errorf("static signature mismatch")
	}
	return nil
}
