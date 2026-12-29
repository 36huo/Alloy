package model

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"regexp"
)

const (
	configAlgorithm = "ed25519"
	staticAlgorithm = "ed25519"

	configSignDomain       = "alloy-config-v1\n"
	staticSignDomain       = "alloy-static-v1\n"
	syncSignDomain         = "alloy-sync-v1\n"
	syncResponseSignDomain = "alloy-sync-response-v1\n"
	upgradeSignDomain      = "alloy-upgrade-v1\n"
)

func domainSignedBytes(domain string, payload []byte) []byte {
	out := make([]byte, 0, len(domain)+len(payload))
	out = append(out, domain...)
	out = append(out, payload...)
	return out
}

// SignConfig signs a versioned config payload with the controller's Ed25519 private key.
func SignConfig(priv ed25519.PrivateKey, payload ConfigPayload) (SignedConfig, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return SignedConfig{}, fmt.Errorf("invalid controller private key")
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return SignedConfig{}, err
	}
	sig := ed25519.Sign(priv, domainSignedBytes(configSignDomain, b))
	return SignedConfig{
		Version:   payload.Version,
		Algorithm: configAlgorithm,
		Payload:   b,
		Signature: base64.StdEncoding.EncodeToString(sig),
	}, nil
}

// VerifyConfig verifies an Ed25519-signed config envelope and returns the decoded payload.
func VerifyConfig(pub ed25519.PublicKey, sc SignedConfig) (*ConfigPayload, error) {
	return verifyConfig(pub, sc, configSignDomain)
}

// VerifyConfigLegacy accepts only the old undomained signature format, for
// migrating a locally cached config state written by an older Controller.
// It must not be used for HTTP config updates.
func VerifyConfigLegacy(pub ed25519.PublicKey, sc SignedConfig) (*ConfigPayload, error) {
	return verifyConfig(pub, sc, "")
}

func verifyConfig(pub ed25519.PublicKey, sc SignedConfig, domain string) (*ConfigPayload, error) {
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
	signed := sc.Payload
	if domain != "" {
		signed = domainSignedBytes(domain, sc.Payload)
	}
	if !ed25519.Verify(pub, signed, sig) {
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
	req.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, domainSignedBytes(staticSignDomain, b)))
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
	if !ed25519.Verify(pub, domainSignedBytes(staticSignDomain, b), sig) {
		return fmt.Errorf("static signature mismatch")
	}
	return nil
}

// SignSyncRequest signs a peer ledger sync request body with the sender's
// per-node Ed25519 key. The signature covers the domain, sender node ID and
// exact request body bytes.
func SignSyncRequest(priv ed25519.PrivateKey, nodeID int64, body []byte) (string, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return "", fmt.Errorf("invalid sync signing key")
	}
	if nodeID <= 0 {
		return "", fmt.Errorf("invalid sync node id")
	}
	prefix := fmt.Sprintf("%s%d\n", syncSignDomain, nodeID)
	signed := domainSignedBytes(prefix, body)
	return base64.StdEncoding.EncodeToString(ed25519.Sign(priv, signed)), nil
}

// VerifySyncRequest verifies a peer ledger sync request signature with the
// sender node's public key from the current signed config.
func VerifySyncRequest(pub ed25519.PublicKey, nodeID int64, body []byte, sigB64 string) error {
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("invalid sync public key")
	}
	if nodeID <= 0 || sigB64 == "" {
		return fmt.Errorf("missing sync signature")
	}
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("invalid sync signature encoding")
	}
	prefix := fmt.Sprintf("%s%d\n", syncSignDomain, nodeID)
	signed := domainSignedBytes(prefix, body)
	if !ed25519.Verify(pub, signed, sig) {
		return fmt.Errorf("sync signature mismatch")
	}
	return nil
}

// SignSyncResponse signs a peer sync response body with the responder's key.
func SignSyncResponse(priv ed25519.PrivateKey, nodeID int64, body []byte) (string, error) {
	if len(priv) != ed25519.PrivateKeySize || nodeID <= 0 {
		return "", fmt.Errorf("invalid sync signing key or node id")
	}
	prefix := fmt.Sprintf("%s%d\n", syncResponseSignDomain, nodeID)
	signed := domainSignedBytes(prefix, body)
	return base64.StdEncoding.EncodeToString(ed25519.Sign(priv, signed)), nil
}

// VerifySyncResponse verifies a peer sync response signature.
func VerifySyncResponse(pub ed25519.PublicKey, nodeID int64, body []byte, sigB64 string) error {
	if len(pub) != ed25519.PublicKeySize || nodeID <= 0 || sigB64 == "" {
		return fmt.Errorf("invalid sync response signature")
	}
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("invalid sync response signature encoding")
	}
	prefix := fmt.Sprintf("%s%d\n", syncResponseSignDomain, nodeID)
	if !ed25519.Verify(pub, domainSignedBytes(prefix, body), sig) {
		return fmt.Errorf("sync response signature mismatch")
	}
	return nil
}

var upgradeVersionRe = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+([-.+][0-9A-Za-z.-]+)?$`)

// ValidUpgradeVersion reports whether v looks like a release tag version.
func ValidUpgradeVersion(v string) bool { return upgradeVersionRe.MatchString(v) }

type upgradePayload struct {
	NodeID  int64  `json:"node_id"`
	Version string `json:"version"`
	URL     string `json:"url"`
	SHA256  string `json:"sha256"`
}

func upgradePayloadBytes(req UpgradeRequest) ([]byte, error) {
	return json.Marshal(upgradePayload{NodeID: req.NodeID, Version: req.Version, URL: req.URL, SHA256: req.SHA256})
}

// SignUpgrade signs a node agent upgrade instruction with the controller key.
func SignUpgrade(priv ed25519.PrivateKey, req *UpgradeRequest) error {
	if len(priv) != ed25519.PrivateKeySize {
		return fmt.Errorf("invalid controller private key")
	}
	b, err := upgradePayloadBytes(*req)
	if err != nil {
		return err
	}
	req.Algorithm = staticAlgorithm
	req.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, domainSignedBytes(upgradeSignDomain, b)))
	return nil
}

// VerifyUpgrade verifies an upgrade instruction signature.
func VerifyUpgrade(pub ed25519.PublicKey, req UpgradeRequest) error {
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("invalid controller public key")
	}
	if req.Signature == "" {
		return fmt.Errorf("missing upgrade signature")
	}
	if req.Algorithm != "" && req.Algorithm != staticAlgorithm {
		return fmt.Errorf("unsupported upgrade signature algorithm")
	}
	sig, err := base64.StdEncoding.DecodeString(req.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("invalid upgrade signature encoding")
	}
	b, err := upgradePayloadBytes(req)
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, domainSignedBytes(upgradeSignDomain, b), sig) {
		return fmt.Errorf("upgrade signature mismatch")
	}
	return nil
}
