package xrayapi_test

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/curve25519"

	"alloy/internal/configgen"
	"alloy/internal/model"
	"alloy/internal/xrayapi"
)

// TestRealShadowTLSXrayChain requires XRAY_BIN and ST_BIN (shadow-tls binary).
// It verifies: Xray SS client -> shadow-tls client -> shadow-tls server -> Xray SS inbound (SS2022 user).
func TestRealShadowTLSXrayChain(t *testing.T) {
	xrayBin := os.Getenv("XRAY_BIN")
	stBin := os.Getenv("ST_BIN")
	if xrayBin == "" || stBin == "" {
		t.Skip("XRAY_BIN and ST_BIN required")
	}
	privRaw := make([]byte, 32)
	_, _ = rand.Read(privRaw)
	pubRaw, err := curve25519.X25519(privRaw, curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	shortRaw := make([]byte, 8)
	_, _ = rand.Read(shortRaw)
	n := &model.Node{
		Name: "live-st", PublicHost: "127.0.0.1", PublicPort: 443,
		RealitySNI: "www.microsoft.com", RealityTarget: "www.microsoft.com:443",
		RealityPrivateKey: base64.RawURLEncoding.EncodeToString(privRaw),
		RealityPublicKey:  base64.RawURLEncoding.EncodeToString(pubRaw),
		RealityShortID:    hex.EncodeToString(shortRaw),
		ShadowTLSSNI:      "www.cloudflare.com", ShadowTLSTarget: "www.cloudflare.com:443",
		ShadowTLSPassword: "test-outer-password-123",
		ShadowTLSPort:     freePort(t), XrayRealityPort: freePort(t), XraySSPort: freePort(t), XrayAPIPort: freePort(t),
		SSMethod: model.SSMethod, SSServerPSK: base64.StdEncoding.EncodeToString(randBytes(16)),
		Enabled: true,
	}
	serverCfg, err := configgen.RenderXray(n)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	serverPath := filepath.Join(dir, "server.json")
	if err := os.WriteFile(serverPath, serverCfg, 0600); err != nil {
		t.Fatal(err)
	}
	server := exec.Command(xrayBin, "run", "-c", serverPath)
	server.Env = append(os.Environ(), "XRAY_LOCATION_ASSET="+filepath.Dir(xrayBin))
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = server.Process.Kill(); _, _ = server.Process.Wait() }()

	// shadow-tls server using our rendered args
	stArgsRaw, err := configgen.RenderShadowTLSArgs(n)
	if err != nil {
		t.Fatal(err)
	}
	stArgs := strings.Fields(strings.ReplaceAll(string(stArgsRaw), "\n", " "))
	stServer := exec.Command(stBin, stArgs...)
	if err := stServer.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stServer.Process.Kill(); _, _ = stServer.Process.Wait() }()

	// wait for xray API, add user, remove bootstrap
	addr := "127.0.0.1:" + itoa(n.XrayAPIPort)
	var cli *xrayapi.Client
	deadline := time.Now().Add(5 * time.Second)
	for {
		cli, err = xrayapi.Dial(addr)
		if err == nil {
			ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
			_, serr := cli.SysStats(ctx)
			cancel()
			if serr == nil {
				break
			}
			cli.Close()
		}
		if time.Now().After(deadline) {
			t.Fatalf("xray API not ready: %v", err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	defer cli.Close()
	ctx := context.Background()
	userKey := base64.StdEncoding.EncodeToString(randBytes(16))
	if err := cli.AddUser(ctx, model.SSInboundTag, xrayapi.UserSpec{Email: "u1@ss", Protocol: xrayapi.ProtoSS2022, SSKey: userKey}); err != nil {
		t.Fatalf("add user: %v", err)
	}
	if err := cli.RemoveUser(ctx, model.SSInboundTag, model.BootstrapEmail); err != nil {
		t.Fatalf("remove bootstrap: %v", err)
	}

	// Optionally route through HAProxy using the rendered SNI config.
	dialPort := n.ShadowTLSPort
	haproxyCmd := os.Getenv("HAPROXY_BIN")
	if haproxyCmd != "" {
		pubPort := freePort(t)
		n.PublicPort = pubPort
		hapCfg, err := configgen.RenderHaproxy(n)
		if err != nil {
			t.Fatal(err)
		}
		mapCfg, err := configgen.RenderHaproxyMap(n)
		if err != nil {
			t.Fatal(err)
		}
		mapPath := filepath.Join(dir, "alloy-routes.map")
		if err := os.WriteFile(mapPath, mapCfg, 0644); err != nil {
			t.Fatal(err)
		}
		hapCfg = append(hapCfg, []byte(fmt.Sprintf("\nfrontend alloy_in\n    bind 127.0.0.1:%d\n    mode tcp\n    tcp-request inspect-delay 5s\n    tcp-request content accept if { req_ssl_hello_type 1 }\n    use_backend %%[req_ssl_sni,lower,map(%s,alloy_unmatched)]\n", pubPort, mapPath))...)
		hapPath := filepath.Join(dir, "haproxy.cfg")
		if err := os.WriteFile(hapPath, hapCfg, 0644); err != nil {
			t.Fatal(err)
		}
		hap := exec.Command(haproxyCmd, "-f", hapPath)
		if err := hap.Start(); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = hap.Process.Kill(); _, _ = hap.Process.Wait() }()
		dialPort = pubPort
		time.Sleep(200 * time.Millisecond)
	}

	// shadow-tls client
	stClientPort := freePort(t)
	stClient := exec.Command(stBin, "--v3", "--strict", "client",
		"--listen", fmt.Sprintf("127.0.0.1:%d", stClientPort),
		"--server", fmt.Sprintf("127.0.0.1:%d", dialPort),
		"--sni", n.ShadowTLSSNI,
		"--password", n.ShadowTLSPassword,
	)
	if err := stClient.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stClient.Process.Kill(); _, _ = stClient.Process.Wait() }()

	// xray client using SS2022 outbound through shadow-tls client
	socksPort := freePort(t)
	clientCfg := map[string]any{
		"log": map[string]any{"loglevel": "warning"},
		"inbounds": []any{map[string]any{
			"listen": "127.0.0.1", "port": socksPort, "protocol": "socks",
			"settings": map[string]any{"udp": false},
		}},
		"outbounds": []any{map[string]any{
			"protocol": "shadowsocks",
			"settings": map[string]any{"servers": []any{map[string]any{
				"address": "127.0.0.1", "port": stClientPort, "method": n.SSMethod,
				"password": n.SSServerPSK + ":" + userKey,
			}}},
		}},
	}
	cb, _ := json.Marshal(clientCfg)
	clientPath := filepath.Join(dir, "client.json")
	if err := os.WriteFile(clientPath, cb, 0600); err != nil {
		t.Fatal(err)
	}
	client := exec.Command(xrayBin, "run", "-c", clientPath)
	client.Env = append(os.Environ(), "XRAY_LOCATION_ASSET="+filepath.Dir(xrayBin))
	if err := client.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Process.Kill(); _, _ = client.Process.Wait() }()

	waitDeadline := time.Now().Add(5 * time.Second)
	for {
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", socksPort), 200*time.Millisecond)
		if err == nil {
			c.Close()
			break
		}
		if time.Now().After(waitDeadline) {
			t.Fatal("client socks port not ready")
		}
		time.Sleep(50 * time.Millisecond)
	}

	hc := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, network, target string) (net.Conn, error) {
			return socks5Dial(fmt.Sprintf("127.0.0.1:%d", socksPort), target)
		},
	}}
	resp, err := hc.Get("http://example.com/")
	if err != nil {
		t.Fatalf("request via shadowtls chain: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()

	deadline = time.Now().Add(3 * time.Second)
	for {
		stats, err := cli.UserStats(ctx)
		if err != nil {
			t.Fatalf("stats: %v", err)
		}
		if u, ok := stats["u1@ss"]; ok && u.Downlink > 0 && u.Uplink > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected u1@ss stats through shadowtls, got %+v", stats)
		}
		time.Sleep(100 * time.Millisecond)
	}
}
