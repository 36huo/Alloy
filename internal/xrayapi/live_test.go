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
	"strconv"
	"testing"
	"time"

	"golang.org/x/crypto/curve25519"

	"alloy/internal/configgen"
	"alloy/internal/model"
	"alloy/internal/xrayapi"
)

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func TestRealXrayAPI(t *testing.T) {
	xrayBin := os.Getenv("XRAY_BIN")
	if xrayBin == "" {
		t.Skip("XRAY_BIN not set")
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
		Name: "live-test", PublicHost: "127.0.0.1", PublicPort: 443,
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
	cfg, err := configgen.RenderXray(n)
	if err != nil {
		t.Fatal(err)
	}
	// Strip the private-IP block rule so the test can reach a local httptest server.
	var cfgMap map[string]any
	if err := json.Unmarshal(cfg, &cfgMap); err != nil {
		t.Fatal(err)
	}
	routing := cfgMap["routing"].(map[string]any)
	rules := routing["rules"].([]any)
	routing["rules"] = []any{rules[0]}
	cfg, _ = json.MarshalIndent(cfgMap, "", "  ")
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfgPath, cfg, 0600); err != nil {
		t.Fatal(err)
	}
	assetDir := filepath.Dir(xrayBin)
	// syntax check
	testCmd := exec.Command(xrayBin, "run", "-test", "-c", cfgPath)
	testCmd.Env = append(os.Environ(), "XRAY_LOCATION_ASSET="+assetDir)
	if out, err := testCmd.CombinedOutput(); err != nil {
		t.Fatalf("xray -test failed: %v\n%s\nconfig:\n%s", err, out, cfg)
	}
	cmd := exec.Command(xrayBin, "run", "-c", cfgPath)
	cmd.Env = append(os.Environ(), "XRAY_LOCATION_ASSET="+assetDir)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	}()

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
			out, _ := cmd.ProcessState, error(nil)
			_ = out
			t.Fatalf("xray API not ready on %s: %v", addr, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	defer cli.Close()
	ctx := context.Background()

	// bootstrap user must exist in SS multi-user inbound
	users, err := cli.ListUsers(ctx, model.SSInboundTag)
	if err != nil {
		t.Fatalf("list ss: %v", err)
	}
	if len(users) != 1 || users[0] != model.BootstrapEmail {
		t.Fatalf("expected bootstrap only, got %v", users)
	}
	// add SS2022 user and VLESS user
	ssKey := base64.StdEncoding.EncodeToString(randBytes(16))
	if err := cli.AddUser(ctx, model.SSInboundTag, xrayapi.UserSpec{Email: "u1@ss", Protocol: xrayapi.ProtoSS2022, SSKey: ssKey}); err != nil {
		t.Fatalf("add ss user: %v", err)
	}
	if err := cli.AddUser(ctx, model.RealityInboundTag, xrayapi.UserSpec{Email: "u1@reality", Protocol: xrayapi.ProtoVLESS, UUID: "11111111-2222-4333-8444-555555555555", Flow: "xtls-rprx-vision"}); err != nil {
		t.Fatalf("add vless user: %v", err)
	}
	// duplicate should error
	if err := cli.AddUser(ctx, model.SSInboundTag, xrayapi.UserSpec{Email: "u1@ss", Protocol: xrayapi.ProtoSS2022, SSKey: ssKey}); !xrayapi.IsAlreadyExists(err) {
		t.Fatalf("expected already exists, got %v", err)
	}
	// remove bootstrap and verify
	if err := cli.RemoveUser(ctx, model.SSInboundTag, model.BootstrapEmail); err != nil {
		t.Fatalf("remove bootstrap: %v", err)
	}
	users, _ = cli.ListUsers(ctx, model.SSInboundTag)
	if len(users) != 1 || users[0] != "u1@ss" {
		t.Fatalf("after bootstrap removal got %v", users)
	}
	users, _ = cli.ListUsers(ctx, model.RealityInboundTag)
	if len(users) != 1 || users[0] != "u1@reality" {
		t.Fatalf("vless list got %v", users)
	}
	// Generate real traffic through the SS2022 inbound using a second Xray as client.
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
				"address": "127.0.0.1", "port": n.XraySSPort, "method": n.SSMethod,
				"password": n.SSServerPSK + ":" + ssKey,
			}}},
		}},
	}
	cb, _ := json.Marshal(clientCfg)
	clientPath := filepath.Join(dir, "client.json")
	if err := os.WriteFile(clientPath, cb, 0600); err != nil {
		t.Fatal(err)
	}
	client := exec.Command(xrayBin, "run", "-c", clientPath)
	client.Env = append(os.Environ(), "XRAY_LOCATION_ASSET="+assetDir)
	if err := client.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = client.Process.Kill()
		_, _ = client.Process.Wait()
	}()
	// wait for socks port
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
	hc := &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return socks5Dial(fmt.Sprintf("127.0.0.1:%d", socksPort), addr)
		},
	}}
	resp, err := hc.Get("http://example.com/")
	if err != nil {
		t.Fatalf("request via ss: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()

	// stats should now attribute traffic to u1@ss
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
			t.Fatalf("expected u1@ss stats, got %+v", stats)
		}
		time.Sleep(100 * time.Millisecond)
	}
	// remove all
	if err := cli.RemoveUser(ctx, model.SSInboundTag, "u1@ss"); err != nil {
		t.Fatal(err)
	}
	if err := cli.RemoveUser(ctx, model.RealityInboundTag, "u1@reality"); err != nil {
		t.Fatal(err)
	}
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

func itoa(v int) string {
	return string(rune('0'+v/10000%10)) + string(rune('0'+v/1000%10)) + string(rune('0'+v/100%10)) + string(rune('0'+v/10%10)) + string(rune('0'+v%10))
}

func socks5Dial(proxyAddr, target string) (net.Conn, error) {
	c, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		return nil, err
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		c.Close()
		return nil, err
	}
	buf := make([]byte, 2)
	if _, err := io.ReadFull(c, buf); err != nil || buf[0] != 5 || buf[1] != 0 {
		c.Close()
		return nil, fmt.Errorf("socks handshake failed")
	}
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		c.Close()
		return nil, err
	}
	port, _ := strconv.Atoi(portStr)
	var req []byte
	if ip := net.ParseIP(host).To4(); ip != nil {
		req = []byte{5, 1, 0, 1, ip[0], ip[1], ip[2], ip[3], byte(port >> 8), byte(port)}
	} else {
		if len(host) > 255 {
			c.Close()
			return nil, fmt.Errorf("host too long")
		}
		req = []byte{5, 1, 0, 3, byte(len(host))}
		req = append(req, []byte(host)...)
		req = append(req, byte(port>>8), byte(port))
	}
	if _, err := c.Write(req); err != nil {
		c.Close()
		return nil, err
	}
	reply := make([]byte, 10)
	if _, err := io.ReadFull(c, reply); err != nil || reply[1] != 0 {
		c.Close()
		return nil, fmt.Errorf("socks connect failed")
	}
	_ = c.SetDeadline(time.Time{})
	return c, nil
}
