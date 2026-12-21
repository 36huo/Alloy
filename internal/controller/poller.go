package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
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
			s.pollNode(ctx, &node, sc)
		}(n)
	}
	wg.Wait()
	cutoff := time.Now().AddDate(0, 0, -90).Format("20060102")
	s.usage.PruneBefore(cutoff)
}

func (s *Server) nodeRequest(ctx context.Context, node *model.Node, method, path string, in, out any) (int, error) {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return 0, err
		}
		body = bytes.NewReader(b)
	}
	reqCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	url := strings.TrimRight(node.APIURL, "/") + path
	req, err := http.NewRequestWithContext(reqCtx, method, url, body)
	if err != nil {
		return 0, err
	}
	if node.APIToken != "" {
		req.Header.Set("Authorization", "Bearer "+node.APIToken)
	}
	if secret, err := s.store.ClusterSecret(); err == nil && secret != "" {
		req.Header.Set("X-Alloy-Cluster-Secret", secret)
	}
	req.Header.Set("X-Alloy-Node-ID", itoa(node.ID))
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

func (s *Server) pollNode(ctx context.Context, node *model.Node, sc model.SignedConfig) {
	var h model.Health
	if _, err := s.nodeRequest(ctx, node, http.MethodGet, "/v1/health", nil, &h); err != nil {
		s.logThrottled("poll-"+itoa(node.ID), 60*time.Second, "controller: node %d (%s) unreachable: %v", node.ID, node.Name, err)
		return
	}
	if h.APIToken != "" && h.APIToken != node.APIToken {
		if err := s.store.UpdateNodeAPIToken(node.ID, h.APIToken); err != nil {
			log.Printf("controller: save node %d api token: %v", node.ID, err)
		} else {
			node.APIToken = h.APIToken
		}
	}
	now := time.Now().Unix()
	appliedVer := h.ConfigVersion
	staticHash := h.StaticHash
	msg := h.Message

	// static config is optional: only nodes with manage_static participate.
	if h.ManageStatic {
		files, hash, err := configgen.RenderStatic(node)
		if err != nil {
			s.logThrottled("static-render-"+itoa(node.ID), 60*time.Second, "controller: render static node %d: %v", node.ID, err)
		} else if hash != h.StaticHash {
			var sr model.StaticResponse
			if _, err := s.nodeRequest(ctx, node, http.MethodPut, "/v1/static", model.StaticRequest{Hash: hash, Files: files}, &sr); err != nil {
				s.logThrottled("static-push-"+itoa(node.ID), 60*time.Second, "controller: push static node %d: %v", node.ID, err)
			} else if sr.Applied {
				staticHash = sr.Hash
				_ = s.store.UpdateNodeStaticHash(node.ID, hash)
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
		} else if pr.AppliedVersion > 0 {
			appliedVer = pr.AppliedVersion
		} else {
			appliedVer = sc.Version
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
