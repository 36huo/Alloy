package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"alloy/internal/configgen"
	"alloy/internal/model"
)

// RunPoller periodically pulls node health/usage and pushes signed config/static
// files to nodes. It blocks until ctx is cancelled.
func (s *Server) RunPoller(ctx context.Context) {
	s.pollAll(ctx)
	t := time.NewTicker(s.pollInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.pollAll(ctx)
		}
	}
}

func (s *Server) pollAll(ctx context.Context) {
	sc, _, err := s.buildSignedConfig()
	if err != nil {
		log.Printf("controller: build config: %v", err)
		return
	}
	nodes, err := s.store.ListNodes()
	if err != nil {
		log.Printf("controller: list nodes: %v", err)
		return
	}
	var wg sync.WaitGroup
	for i := range nodes {
		n := nodes[i]
		if strings.TrimSpace(n.APIURL) == "" {
			continue
		}
		wg.Add(1)
		go func(node model.Node) {
			defer wg.Done()
			if !node.Enabled {
				s.pollDisabledNode(ctx, &node, sc)
				return
			}
			s.pollNode(ctx, &node, sc)
		}(n)
	}
	wg.Wait()
	now := time.Now()
	if err := s.store.RecordDailyLedger(now, s.usage.Snapshot()); err != nil {
		log.Printf("controller: record daily usage: %v", err)
	}
	cutoff := now.AddDate(0, 0, -90).Format("20060102")
	s.usage.PruneBefore(cutoff)
}

func (s *Server) nodeRequest(ctx context.Context, node *model.Node, method, path string, in, out any) (int, error) {
	return s.nodeRequestTimeout(ctx, node, method, path, in, out, 6*time.Second)
}

func (s *Server) nodeRequestTimeout(ctx context.Context, node *model.Node, method, path string, in, out any, timeout time.Duration) (int, error) {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return 0, err
		}
		body = bytes.NewReader(b)
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	url := strings.TrimRight(node.APIURL, "/") + path
	req, err := http.NewRequestWithContext(reqCtx, method, url, body)
	if err != nil {
		return 0, err
	}
	if node.APIToken != "" {
		req.Header.Set("Authorization", "Bearer "+node.APIToken)
	}
	req.Header.Set("X-Alloy-Node-ID", itoa(node.ID))
	req.Header.Set("X-Alloy-Controller-Public-Key", s.signingPublicKeyB64())
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := s.httpc.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return resp.StatusCode, &httpStatusError{status: resp.StatusCode, body: strings.TrimSpace(string(data))}
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			return resp.StatusCode, err
		}
	}
	return resp.StatusCode, nil
}

type httpStatusError struct {
	status int
	body   string
}

func (e *httpStatusError) Error() string {
	return "HTTP " + itoa(int64(e.status)) + ": " + e.body
}

func itoa(v int64) string {
	if v == 0 {
		return "0"
	}
	neg := v < 0
	if neg {
		v = -v
	}
	var b [20]byte
	i := len(b)
	for v > 0 {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

// legacyStaticAgent reports whether the node runs an agent older than v0.1.12,
// which does not load HAProxy configs from /etc/haproxy/conf.d/ and has no
// static frontend/control SNI list or dynamic SNI map file. Pushing the new controller-rendered main config
// to such a node would make HAProxy fail validation, so defer static pushes
// until the node is redeployed with a newer agent/install script.
func legacyStaticAgent(version string) bool {
	v := strings.TrimPrefix(strings.TrimSpace(version), "v")
	parts := strings.SplitN(v, ".", 3)
	if len(parts) != 3 {
		return false
	}
	major, err1 := strconv.Atoi(parts[0])
	minor, err2 := strconv.Atoi(parts[1])
	patchStr := parts[2]
	if i := strings.IndexAny(patchStr, "-+"); i >= 0 {
		patchStr = patchStr[:i]
	}
	patch, err3 := strconv.Atoi(patchStr)
	if err1 != nil || err2 != nil || err3 != nil {
		return false
	}
	if major != 0 {
		return false
	}
	return minor < 1 || (minor == 1 && patch < 12)
}

// pollDisabledNode only delivers a newer signed config (which carries the
// disabled policy so the agent removes all users), and never pulls usage,
// pushes static files or refreshes node status.
func (s *Server) pollDisabledNode(ctx context.Context, node *model.Node, sc model.SignedConfig) {
	var h model.Health
	if _, err := s.nodeRequest(ctx, node, http.MethodGet, "/v1/health", nil, &h); err != nil {
		s.logThrottled("poll-disabled-"+itoa(node.ID), 60*time.Second, "controller: disabled node %d (%s) unreachable: %v", node.ID, node.Name, err)
		return
	}
	if err := s.store.RecordNodeNIC(time.Now(), node.ID, node.Name, h.NodeQuotaCycle, h.NodeQuotaRx, h.NodeQuotaTx); err != nil {
		s.logThrottled("daily-nic-"+itoa(node.ID), 60*time.Second, "controller: record daily NIC node %d: %v", node.ID, err)
	}
	if h.ConfigVersion < sc.Version {
		rev, err := s.buildRevocationConfig(sc.Version, node.ID)
		if err != nil {
			s.logThrottled("config-revoke-"+itoa(node.ID), 60*time.Second, "controller: build revocation config for disabled node %d: %v", node.ID, err)
			return
		}
		var pr model.PutConfigResponse
		if _, err := s.nodeRequest(ctx, node, http.MethodPut, "/v1/config", rev, &pr); err != nil {
			s.logThrottled("config-push-disabled-"+itoa(node.ID), 60*time.Second, "controller: push disabled config node %d: %v", node.ID, err)
		} else if !pr.Updated || pr.AppliedVersion < sc.Version {
			s.logThrottled("config-push-disabled-verify-"+itoa(node.ID), 60*time.Second, "controller: disabled node %d did not apply revocation config (updated=%v applied=%d want=%d)", node.ID, pr.Updated, pr.AppliedVersion, sc.Version)
		}
	}
}

func (s *Server) pollNode(ctx context.Context, node *model.Node, sc model.SignedConfig) {
	var h model.Health
	if _, err := s.nodeRequest(ctx, node, http.MethodGet, "/v1/health", nil, &h); err != nil {
		s.logThrottled("poll-"+itoa(node.ID), 60*time.Second, "controller: node %d (%s) unreachable: %v", node.ID, node.Name, err)
		return
	}
	nowTime := time.Now()
	now := nowTime.Unix()
	appliedVer := h.ConfigVersion
	staticHash := h.StaticHash
	msg := h.Message
	if err := s.store.RecordNodeNIC(nowTime, node.ID, node.Name, h.NodeQuotaCycle, h.NodeQuotaRx, h.NodeQuotaTx); err != nil {
		s.logThrottled("daily-nic-"+itoa(node.ID), 60*time.Second, "controller: record daily NIC node %d: %v", node.ID, err)
	}
	if key := strings.TrimSpace(h.SyncPublicKey); key != "" && key != node.SyncPublicKey {
		if _, err := model.DecodePublicKey(key); err == nil {
			if err := s.store.UpdateNodeSyncPublicKey(node.ID, key); err == nil {
				node.SyncPublicKey = key
				s.bumpConfigVersion()
			}
		} else {
			s.logThrottled("sync-key-"+itoa(node.ID), 60*time.Second, "controller: node %d reported invalid sync public key: %v", node.ID, err)
		}
	}

	// static config is optional: only nodes with manage_static participate.
	if h.ManageStatic && legacyStaticAgent(h.Version) {
		s.logThrottled("static-legacy-"+itoa(node.ID), 5*time.Minute,
			"controller: node %d (%s) agent %s predates split HAProxy control config; skipping static push (re-run deploy.sh to upgrade)",
			node.ID, node.Name, h.Version)
	} else if h.ManageStatic {
		files, hash, err := configgen.RenderStatic(node)
		if err != nil {
			s.logThrottled("static-render-"+itoa(node.ID), 60*time.Second, "controller: render static node %d: %v", node.ID, err)
		} else if hash != h.StaticHash {
			req := model.StaticRequest{Version: sc.Version, Hash: hash, Files: files}
			if err := model.SignStatic(s.signingPriv, &req); err != nil {
				s.logThrottled("static-sign-"+itoa(node.ID), 60*time.Second, "controller: sign static node %d: %v", node.ID, err)
			} else {
				var sr model.StaticResponse
				if _, err := s.nodeRequest(ctx, node, http.MethodPut, "/v1/static", req, &sr); err != nil {
					s.logThrottled("static-push-"+itoa(node.ID), 60*time.Second, "controller: push static node %d: %v", node.ID, err)
				} else if sr.Applied {
					staticHash = sr.Hash
					_ = s.store.UpdateNodeStaticHash(node.ID, hash)
				}
			}
		}
	}

	// push newest signed user config if the node is behind.
	if h.ConfigVersion < sc.Version {
		var pr model.PutConfigResponse
		if _, err := s.nodeRequest(ctx, node, http.MethodPut, "/v1/config", sc, &pr); err != nil {
			s.logThrottled("config-push-"+itoa(node.ID), 60*time.Second, "controller: push config node %d: %v", node.ID, err)
			if msg == "" {
				msg = "config push failed: " + err.Error()
			}
		} else if pr.AppliedVersion >= sc.Version {
			appliedVer = pr.AppliedVersion
		} else {
			if msg == "" {
				msg = "config push not applied"
			}
			s.logThrottled("config-push-verify-"+itoa(node.ID), 60*time.Second, "controller: node %d did not apply config (applied=%d want=%d)", node.ID, pr.AppliedVersion, sc.Version)
		}
	}

	// pull merged ledger view for the panel.
	var ur model.UsageResponse
	if _, err := s.nodeRequest(ctx, node, http.MethodGet, "/v1/usage", nil, &ur); err != nil {
		s.logThrottled("usage-"+itoa(node.ID), 60*time.Second, "controller: pull usage node %d: %v", node.ID, err)
	} else if len(ur.Ledger) > 0 {
		s.usage.Merge(ur.Ledger)
	}

	st := &model.NodeStatus{
		NodeID:               node.ID,
		LastSeen:             now,
		AgentVersion:         h.Version,
		AgentArch:            h.Arch,
		ConfigVersion:        appliedVer,
		XrayOK:               h.XrayOK,
		Drained:              h.Drained,
		UserCount:            h.UserCount,
		Hostname:             h.Hostname,
		Load1:                h.Load1,
		MemTotal:             h.MemTotal,
		MemUsed:              h.MemUsed,
		NICRxTotal:           h.NICRxTotal,
		NICTxTotal:           h.NICTxTotal,
		StaticHash:           staticHash,
		Epoch:                h.Epoch,
		ProviderRX:           h.NodeQuotaRx,
		ProviderTX:           h.NodeQuotaTx,
		ProviderCounted:      h.ProviderCounted,
		ProviderQuotaBytes:   h.ProviderQuotaBytes,
		ProviderDrainPercent: h.ProviderDrainPercent,
		Message:              msg,
		LedgerEntries:        h.LedgerEntries,
		LedgerDigest:         h.LedgerDigest,
		SyncPeers:            h.SyncPeers,
	}
	if err := s.store.UpsertNodeStatus(st); err != nil {
		log.Printf("controller: upsert status node %d: %v", node.ID, err)
	}
}
