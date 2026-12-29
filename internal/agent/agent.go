package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"alloy/internal/configgen"
	"alloy/internal/ledger"
	"alloy/internal/model"
	"alloy/internal/xrayapi"
)

var emailRe = regexp.MustCompile(`^u([0-9]+)@(reality|ss)$`)

var procNetDevPath = "/proc/net/dev"

type Agent struct {
	cfg      Config
	backend  xrayapi.Backend
	httpc    *http.Client
	syncPriv ed25519.PrivateKey

	mu            sync.Mutex
	st            *persistedState
	cfgPayload    *model.ConfigPayload
	ownedConfig   *model.SignedConfig
	controllerPub ed25519.PublicKey
	lastUserCount int
	lastXrayOK    bool
	lastMessage   string
	hostname      string
	syncStatus    map[int64]model.PeerSyncStatus

	ledger      *ledger.Ledger
	saveMu      sync.Mutex
	reconcileMu sync.Mutex
	reconcileCh chan struct{}

	httpSrv    *http.Server
	listenAddr string

	logMu    sync.Mutex
	lastLogs map[string]time.Time

	syncRateMu sync.Mutex
	syncRate   map[string]*syncRateWindow
	syncSem    chan struct{}

	upgrading bool
}

type syncRateWindow struct {
	windowStart time.Time
	count       int
}

const (
	maxSyncBodyBytes  = 4 << 20
	maxSyncEntries    = 20000
	maxSyncErrSnippet = 256
	syncRateLimit     = 60
	syncRateWindowDur = time.Minute
	maxSyncConcurrent = 8
)

func New(cfg Config) (*Agent, error) {
	var backend xrayapi.Backend
	if cfg.Mock {
		backend = xrayapi.NewMock(cfg.MockTraffic)
	} else {
		c, err := xrayapi.Dial(cfg.XrayAPI)
		if err != nil {
			return nil, err
		}
		backend = c
	}
	return NewWithBackend(cfg, backend)
}

func NewWithBackend(cfg Config, backend xrayapi.Backend) (*Agent, error) {
	st, err := loadState(cfg.StateDir)
	if err != nil {
		log.Printf("agent: load state: %v (starting fresh)", err)
		st = &persistedState{LastStats: map[string]model.UserUsage{}}
	}
	if st.Epoch == "" {
		b := make([]byte, 8)
		_, _ = rand.Read(b)
		st.Epoch = hex.EncodeToString(b)
	}
	syncSeed, err := base64.StdEncoding.DecodeString(st.SyncKeySeed)
	if err != nil || len(syncSeed) != ed25519.SeedSize {
		syncSeed = make([]byte, ed25519.SeedSize)
		if _, rerr := rand.Read(syncSeed); rerr != nil {
			return nil, rerr
		}
		st.SyncKeySeed = base64.StdEncoding.EncodeToString(syncSeed)
	}
	l := ledger.New()
	l.Load(st.Ledger)
	// Keep roughly three months of ledger entries.
	cutoff := time.Now().AddDate(0, 0, -90).Format("20060102")
	l.PruneBefore(cutoff)
	host, _ := os.Hostname()
	a := &Agent{
		cfg:         cfg,
		backend:     backend,
		httpc:       &http.Client{Timeout: 6 * time.Second},
		syncPriv:    ed25519.NewKeyFromSeed(syncSeed),
		st:          st,
		hostname:    host,
		ledger:      l,
		reconcileCh: make(chan struct{}, 1),
		lastLogs:    map[string]time.Time{},
		syncStatus:  map[int64]model.PeerSyncStatus{},
		syncRate:    map[string]*syncRateWindow{},
		syncSem:     make(chan struct{}, maxSyncConcurrent),
	}
	pubB64 := cfg.ControllerPublicKey
	if pubB64 == "" {
		pubB64 = st.ControllerPublicKey
	}
	if pubB64 != "" {
		if pub, err := model.DecodePublicKey(pubB64); err == nil {
			a.controllerPub = pub
		} else {
			log.Printf("agent: invalid controller public key: %v", err)
		}
	}
	if st.Config != nil {
		if len(a.controllerPub) == 0 {
			log.Printf("agent: cached config ignored: controller public key not pinned")
		} else if p, err := model.VerifyConfig(a.controllerPub, *st.Config); err == nil {
			a.ownedConfig = st.Config
			a.cfgPayload = p
		} else if p, legacyErr := model.VerifyConfigLegacy(a.controllerPub, *st.Config); legacyErr == nil {
			// Migration path: keep serving the last config cached by an older
			// Controller until a new domain-separated config is pushed.
			log.Printf("agent: loaded legacy cached config version %d", p.Version)
			a.ownedConfig = st.Config
			a.cfgPayload = p
		} else {
			log.Printf("agent: cached config signature invalid: %v", err)
		}
	}
	return a, nil
}

func (a *Agent) SyncPublicKeyB64() string {
	return model.EncodePublicKey(a.syncPriv.Public().(ed25519.PublicKey))
}

func (a *Agent) Close() error {
	if a.backend != nil {
		return a.backend.Close()
	}
	return nil
}

func (a *Agent) Addr() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.listenAddr
}

func (a *Agent) nodeIDLocked() int64 {
	if a.cfg.NodeID > 0 {
		return a.cfg.NodeID
	}
	return a.st.NodeID
}

func (a *Agent) nodeID() int64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.nodeIDLocked()
}

func (a *Agent) logThrottled(key string, dur time.Duration, format string, args ...any) {
	a.logMu.Lock()
	defer a.logMu.Unlock()
	if t, ok := a.lastLogs[key]; ok && time.Since(t) < dur {
		return
	}
	a.lastLogs[key] = time.Now()
	log.Printf(format, args...)
}

func (a *Agent) kickReconcile() {
	select {
	case a.reconcileCh <- struct{}{}:
	default:
	}
}

func (a *Agent) persist() error {
	a.saveMu.Lock()
	defer a.saveMu.Unlock()
	a.mu.Lock()
	a.st.Ledger = a.ledger.Snapshot()
	b, err := json.Marshal(a.st)
	a.mu.Unlock()
	if err != nil {
		log.Printf("agent: marshal state: %v", err)
		return err
	}
	if err := writeStateBytes(a.cfg.StateDir, b); err != nil {
		log.Printf("agent: save state: %v", err)
		return err
	}
	return nil
}

func (a *Agent) Run(ctx context.Context) error {
	if a.st.Epoch == "" {
		b := make([]byte, 8)
		_, _ = rand.Read(b)
		a.st.Epoch = hex.EncodeToString(b)
	}
	ln, err := net.Listen("tcp", a.cfg.Listen)
	if err != nil {
		return err
	}
	a.mu.Lock()
	a.listenAddr = ln.Addr().String()
	a.mu.Unlock()
	a.httpSrv = &http.Server{
		Handler:           a.routes(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
	}
	go func() {
		if err := a.httpSrv.Serve(ln); err != nil && err != http.ErrServerClosed {
			log.Printf("agent: http server: %v", err)
		}
	}()
	a.persist()
	log.Printf("agent: node_id=%d listening=%s xray_api=%s mock=%v sync=%s stats=%s", a.nodeID(), ln.Addr(), a.cfg.XrayAPI, a.cfg.Mock, a.cfg.SyncInterval, a.cfg.StatsInterval)

	a.updateNICGuard(ctx)
	a.reconcile(ctx)

	reconcileT := time.NewTicker(a.cfg.ReconcileInterval)
	statsT := time.NewTicker(a.cfg.StatsInterval)
	syncT := time.NewTicker(a.cfg.SyncInterval)
	defer reconcileT.Stop()
	defer statsT.Stop()
	defer syncT.Stop()

	for {
		select {
		case <-ctx.Done():
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = a.httpSrv.Shutdown(shutdownCtx)
			cancel()
			a.persist()
			return nil
		case <-reconcileT.C:
			a.updateNICGuard(ctx)
			a.reconcile(ctx)
		case <-a.reconcileCh:
			a.reconcile(ctx)
		case <-statsT.C:
			a.collectStats(ctx)
		case <-syncT.C:
			a.syncPeers(ctx)
		}
	}
}

func (a *Agent) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/health", a.authNode(a.handleHealth))
	mux.HandleFunc("PUT /v1/config", a.authNode(a.handlePutConfig))
	mux.HandleFunc("PUT /v1/static", a.authNode(a.handlePutStatic))
	mux.HandleFunc("POST /v1/upgrade", a.authNode(a.handleUpgrade))
	mux.HandleFunc("GET /v1/usage", a.authNode(a.handleUsage))
	mux.HandleFunc("POST /v1/sync", a.handleSync)
	return mux
}

func (a *Agent) authNode(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		token := strings.TrimPrefix(auth, "Bearer ")
		if !strings.HasPrefix(auth, "Bearer ") || a.cfg.APIToken == "" || subtle.ConstantTimeCompare([]byte(token), []byte(a.cfg.APIToken)) != 1 {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
			return
		}
		if pubHeader := strings.TrimSpace(r.Header.Get("X-Alloy-Controller-Public-Key")); pubHeader != "" {
			if err := a.pinControllerPublicKey(pubHeader); err != nil {
				writeJSON(w, http.StatusUnauthorized, map[string]any{"error": err.Error()})
				return
			}
		}
		if len(a.getControllerPublicKey()) == 0 {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "controller public key not pinned"})
			return
		}
		var headerID int64
		if hid := strings.TrimSpace(r.Header.Get("X-Alloy-Node-ID")); hid != "" {
			if v, err := strconv.ParseInt(hid, 10, 64); err == nil && v > 0 {
				headerID = v
			}
		}
		a.mu.Lock()
		cur := a.nodeIDLocked()
		if headerID > 0 {
			if cur > 0 && cur != headerID {
				a.mu.Unlock()
				writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "node id mismatch"})
				return
			}
			if cur == 0 {
				a.st.NodeID = headerID
				a.mu.Unlock()
				a.persist()
			} else {
				a.mu.Unlock()
			}
		} else {
			if cur == 0 {
				a.mu.Unlock()
				writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "missing node id"})
				return
			}
			a.mu.Unlock()
		}
		next(w, r)
	}
}

func (a *Agent) pinControllerPublicKey(b64 string) error {
	pub, err := model.DecodePublicKey(b64)
	if err != nil {
		return err
	}
	a.mu.Lock()
	if len(a.controllerPub) > 0 {
		if !bytes.Equal(a.controllerPub, pub) {
			a.mu.Unlock()
			return fmt.Errorf("controller public key mismatch")
		}
		a.mu.Unlock()
		return nil
	}
	a.controllerPub = pub
	a.st.ControllerPublicKey = model.EncodePublicKey(pub)
	a.mu.Unlock()
	a.persist()
	log.Printf("agent: pinned controller public key")
	return nil
}

func (a *Agent) getControllerPublicKey() ed25519.PublicKey {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.controllerPub
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func readJSONBody(r *http.Request, v any) error {
	defer r.Body.Close()
	dec := json.NewDecoder(io.LimitReader(r.Body, 4<<20))
	if err := dec.Decode(v); err != nil && err != io.EOF {
		return err
	}
	return nil
}

func configNodeByID(cfg *model.ConfigPayload, nodeID int64) (model.ConfigNode, bool) {
	if cfg == nil {
		return model.ConfigNode{}, false
	}
	for _, n := range cfg.Nodes {
		if n.ID == nodeID {
			return n, true
		}
	}
	return model.ConfigNode{}, false
}

func configNodePolicy(cfg *model.ConfigPayload, nodeID int64) (model.NodePolicy, bool) {
	n, ok := configNodeByID(cfg, nodeID)
	return n.Policy, ok
}

func policyForNode(cfg *model.ConfigPayload, nodeID int64) model.NodePolicy {
	p, _ := configNodePolicy(cfg, nodeID)
	return p
}

// selfInactive reports whether this node is disabled or absent from the
// current signed config. Deleted/revoked nodes are removed from cfg.Nodes, so
// absence is treated as inactive.
func (a *Agent) selfInactiveLocked() bool {
	if a.cfgPayload == nil {
		return false
	}
	p, present := configNodePolicy(a.cfgPayload, a.nodeIDLocked())
	return !present || p.Disabled
}

func (a *Agent) selfInactive() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.selfInactiveLocked()
}

func settingsFor(cfg *model.ConfigPayload) (int, *time.Location) {
	resetDay := 1
	tz := "Asia/Shanghai"
	if cfg != nil {
		if cfg.Settings.DefaultResetDay >= 1 && cfg.Settings.DefaultResetDay <= 31 {
			resetDay = cfg.Settings.DefaultResetDay
		}
		if cfg.Settings.Timezone != "" {
			tz = cfg.Settings.Timezone
		}
	}
	loc, err := time.LoadLocation(tz)
	if err != nil {
		loc = time.Local
	}
	return resetDay, loc
}

func countedBytes(mode string, rx, tx uint64) uint64 {
	switch mode {
	case "tx":
		return tx
	case "rx":
		return rx
	default:
		return rx + tx
	}
}

func (a *Agent) currentVersion() int64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.cfgPayload == nil {
		return 0
	}
	return a.cfgPayload.Version
}

func (a *Agent) handleHealth(w http.ResponseWriter, r *http.Request) {
	rx, tx, _ := readNIC(procNetDevPath)
	load1, _ := readLoad1()
	memTotal, memUsed, _ := readMem()
	ledgerEntries := a.ledger.Len()
	ledgerDigest := a.ledger.Digest()

	a.mu.Lock()
	cfgVer := int64(0)
	if a.cfgPayload != nil {
		cfgVer = a.cfgPayload.Version
	}
	policy := policyForNode(a.cfgPayload, a.nodeIDLocked())
	peers := make([]model.PeerSyncStatus, 0, len(a.syncStatus))
	for _, ps := range a.syncStatus {
		peers = append(peers, ps)
	}
	sort.Slice(peers, func(i, j int) bool { return peers[i].NodeID < peers[j].NodeID })
	hb := model.Health{
		NodeID:               a.nodeIDLocked(),
		Version:              a.cfg.Version,
		ConfigVersion:        cfgVer,
		XrayOK:               a.lastXrayOK,
		UserCount:            a.lastUserCount,
		Hostname:             a.hostname,
		Load1:                load1,
		MemTotal:             memTotal,
		MemUsed:              memUsed,
		NICRxTotal:           rx,
		NICTxTotal:           tx,
		StaticHash:           a.st.StaticHash,
		SyncPublicKey:        a.SyncPublicKeyB64(),
		Arch:                 runtime.GOARCH,
		ManageStatic:         a.cfg.ManageStatic,
		Epoch:                a.st.Epoch,
		Drained:              a.st.Draining || policy.ManualDrain,
		NodeQuotaCycle:       a.st.NodeQuotaCycle,
		NodeQuotaRx:          a.st.NodeQuotaRx,
		NodeQuotaTx:          a.st.NodeQuotaTx,
		ProviderCounted:      countedBytes(policy.ProviderCountMode, a.st.NodeQuotaRx, a.st.NodeQuotaTx),
		ProviderQuotaBytes:   policy.ProviderQuotaBytes,
		ProviderDrainPercent: policy.ProviderDrainPercent,
		LedgerEntries:        ledgerEntries,
		LedgerDigest:         ledgerDigest,
		SyncPeers:            peers,
		Message:              a.lastMessage,
	}
	a.mu.Unlock()
	writeJSON(w, http.StatusOK, hb)
}

func (a *Agent) updatePeerStatus(peer model.ConfigNode, fn func(*model.PeerSyncStatus)) {
	a.mu.Lock()
	defer a.mu.Unlock()
	ps := a.syncStatus[peer.ID]
	ps.NodeID = peer.ID
	ps.Name = peer.Name
	ps.APIURL = peer.APIURL
	fn(&ps)
	ps.LastError = clampErrorString(ps.LastError, 512)
	a.syncStatus[peer.ID] = ps
}

func (a *Agent) handleUsage(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	ver := int64(0)
	if a.cfgPayload != nil {
		ver = a.cfgPayload.Version
	}
	a.mu.Unlock()
	writeJSON(w, http.StatusOK, model.UsageResponse{
		NodeID:        a.nodeID(),
		ConfigVersion: ver,
		Ledger:        a.ledger.Snapshot(),
	})
}

func (a *Agent) acceptSignedConfig(sc model.SignedConfig) (bool, error) {
	pub := a.getControllerPublicKey()
	if len(pub) == 0 {
		return false, fmt.Errorf("controller public key not pinned")
	}
	payload, err := model.VerifyConfig(pub, sc)
	if err != nil {
		return false, err
	}
	if payload.RevokeNodeID != 0 && payload.RevokeNodeID != a.nodeID() {
		return false, fmt.Errorf("revocation config targets node %d, not this node", payload.RevokeNodeID)
	}
	a.mu.Lock()
	cur := int64(0)
	if a.cfgPayload != nil {
		cur = a.cfgPayload.Version
	}
	if payload.Version <= cur {
		a.mu.Unlock()
		return false, nil
	}
	scCopy := sc
	prevOwned := a.ownedConfig
	prevPayload := a.cfgPayload
	prevStConfig := a.st.Config
	a.ownedConfig = &scCopy
	a.cfgPayload = payload
	a.st.Config = &scCopy
	cutoff := time.Now().AddDate(0, 0, -90).Format("20060102")
	a.ledger.PruneBefore(cutoff)
	a.mu.Unlock()
	if err := a.persist(); err != nil {
		// Roll back the in-memory config if it could not be persisted; a node
		// that restarts with the old config must not be considered revoked.
		a.mu.Lock()
		a.ownedConfig = prevOwned
		a.cfgPayload = prevPayload
		a.st.Config = prevStConfig
		a.mu.Unlock()
		return false, fmt.Errorf("persist config: %w", err)
	}
	log.Printf("agent: accepted config version %d", payload.Version)
	a.kickReconcile()
	return true, nil
}

func (a *Agent) handlePutConfig(w http.ResponseWriter, r *http.Request) {
	var sc model.SignedConfig
	if err := readJSONBody(r, &sc); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "bad request"})
		return
	}
	updated, err := a.acceptSignedConfig(sc)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, model.PutConfigResponse{AppliedVersion: a.currentVersion(), Updated: updated})
}

const (
	maxUpgradeBinaryBytes = 128 << 20
	upgradeVersionRe      = `^v[0-9]+\.[0-9]+\.[0-9]+([-.+][0-9A-Za-z.-]+)?$`
)

var upgradeVersionPattern = regexp.MustCompile(upgradeVersionRe)

func validateUpgradeURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("invalid upgrade URL")
	}
	if !strings.EqualFold(u.Scheme, "https") || u.Host == "" || u.User != nil {
		return fmt.Errorf("upgrade URL must be https")
	}
	host := strings.ToLower(u.Hostname())
	if host == "github.com" || strings.HasSuffix(host, ".githubusercontent.com") {
		return nil
	}
	return fmt.Errorf("upgrade URL host not allowed: %s", host)
}

func validateUpgradeRequest(req model.UpgradeRequest, selfID int64) error {
	if req.NodeID <= 0 || req.NodeID != selfID {
		return fmt.Errorf("upgrade request node id mismatch")
	}
	if !model.ValidUpgradeVersion(req.Version) || !upgradeVersionPattern.MatchString(req.Version) {
		return fmt.Errorf("invalid upgrade version")
	}
	if err := validateUpgradeURL(req.URL); err != nil {
		return err
	}
	if len(req.SHA256) != 64 {
		return fmt.Errorf("invalid upgrade sha256")
	}
	if _, err := hex.DecodeString(req.SHA256); err != nil {
		return fmt.Errorf("invalid upgrade sha256")
	}
	return nil
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'"
}

func (a *Agent) upgradeTargetBinary() (string, error) {
	p := strings.TrimSpace(a.cfg.UpgradeBinaryPath)
	if p == "" {
		exe, err := os.Executable()
		if err != nil {
			return "", err
		}
		p = exe
	}
	if resolved, err := filepath.EvalSymlinks(p); err == nil {
		p = resolved
	}
	return filepath.Clean(p), nil
}

func (a *Agent) upgradeService(binaryPath string) string {
	if s := strings.TrimSpace(a.cfg.UpgradeService); s != "" {
		return s
	}
	if strings.Contains(filepath.Base(binaryPath), "agent-lite") {
		return "alloy-agent-lite"
	}
	return "alloy-agent"
}

func copyFileForBackup(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(dst)
		return err
	}
	if err := out.Sync(); err != nil {
		out.Close()
		os.Remove(dst)
		return err
	}
	if err := out.Close(); err != nil {
		os.Remove(dst)
		return err
	}
	return os.Chmod(dst, 0755)
}

func (a *Agent) scheduleUpgrade(parent context.Context, req model.UpgradeRequest) error {
	target, err := a.upgradeTargetBinary()
	if err != nil {
		return fmt.Errorf("locate current binary: %w", err)
	}
	service := a.upgradeService(target)
	systemdRun, err := exec.LookPath("systemd-run")
	if err != nil {
		return fmt.Errorf("systemd-run not found: %w", err)
	}
	dir := filepath.Dir(target)
	tmpFile, err := os.CreateTemp(dir, ".alloy-upgrade-*")
	if err != nil {
		return fmt.Errorf("create temp binary: %w", err)
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			os.Remove(tmpPath)
		}
	}()
	ctx, cancel := context.WithTimeout(parent, 5*time.Minute)
	defer cancel()
	client := &http.Client{
		Timeout: 5 * time.Minute,
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if len(via) > 5 {
				return fmt.Errorf("too many redirects")
			}
			return validateUpgradeURL(r.URL.String())
		},
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, req.URL, nil)
	if err != nil {
		tmpFile.Close()
		return err
	}
	httpReq.Header.Set("User-Agent", "alloy-agent-upgrade")
	resp, err := client.Do(httpReq)
	if err != nil {
		tmpFile.Close()
		return fmt.Errorf("download binary: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		tmpFile.Close()
		return fmt.Errorf("download binary: HTTP %d", resp.StatusCode)
	}
	hasher := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(tmpFile, hasher), io.LimitReader(resp.Body, maxUpgradeBinaryBytes+1))
	if copyErr != nil {
		tmpFile.Close()
		return fmt.Errorf("download binary: %w", copyErr)
	}
	if n > maxUpgradeBinaryBytes {
		tmpFile.Close()
		return fmt.Errorf("upgrade binary too large")
	}
	if err := tmpFile.Sync(); err != nil {
		tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}
	sum := hex.EncodeToString(hasher.Sum(nil))
	if !strings.EqualFold(sum, req.SHA256) {
		return fmt.Errorf("upgrade sha256 mismatch")
	}
	if err := os.Chmod(tmpPath, 0755); err != nil {
		return err
	}
	// Verify the downloaded binary runs and reports the expected version.
	vctx, vcancel := context.WithTimeout(context.Background(), 10*time.Second)
	out, verr := exec.CommandContext(vctx, tmpPath, "--version").CombinedOutput()
	vcancel()
	if verr != nil {
		return fmt.Errorf("verify new binary: %v: %s", verr, clampErrorString(string(out), 200))
	}
	if !strings.Contains(string(out), req.Version) {
		return fmt.Errorf("new binary version mismatch: %s", clampErrorString(string(out), 200))
	}
	backupPath := filepath.Join(dir, fmt.Sprintf(".%s.bak.%d", filepath.Base(target), time.Now().UnixNano()))
	if err := copyFileForBackup(target, backupPath); err != nil {
		return fmt.Errorf("backup current binary: %w", err)
	}
	if err := os.MkdirAll(a.cfg.StateDir, 0755); err != nil {
		os.Remove(backupPath)
		return err
	}
	scriptPath := filepath.Join(a.cfg.StateDir, fmt.Sprintf(".alloy-upgrade-%d.sh", time.Now().UnixNano()))
	script := "#!/bin/sh\n" +
		"sleep 1\n" +
		"if ! mv -f " + shellQuote(tmpPath) + " " + shellQuote(target) + "; then\n" +
		"  rm -f " + shellQuote(tmpPath) + " " + shellQuote(backupPath) + " " + shellQuote(scriptPath) + "\n" +
		"  exit 1\n" +
		"fi\n" +
		"systemctl restart " + shellQuote(service) + " >/dev/null 2>&1\n" +
		"sleep 20\n" +
		"if systemctl is-active --quiet " + shellQuote(service) + "; then\n" +
		"  rm -f " + shellQuote(backupPath) + "\n" +
		"else\n" +
		"  mv -f " + shellQuote(backupPath) + " " + shellQuote(target) + "\n" +
		"  systemctl restart " + shellQuote(service) + " >/dev/null 2>&1\n" +
		"fi\n" +
		"rm -f " + shellQuote(scriptPath) + "\n"
	if err := os.WriteFile(scriptPath, []byte(script), 0700); err != nil {
		os.Remove(backupPath)
		return err
	}
	unit := fmt.Sprintf("alloy-agent-upgrade-%d-%d", a.nodeID(), time.Now().UnixNano())
	cmd := exec.Command(systemdRun, "--quiet", "--collect", "--unit="+unit, "/bin/sh", scriptPath)
	if out, err := cmd.CombinedOutput(); err != nil {
		os.Remove(backupPath)
		os.Remove(scriptPath)
		return fmt.Errorf("schedule upgrade helper: %v: %s", err, clampErrorString(string(out), 200))
	}
	cleanupTmp = false // helper now owns tmpPath/backupPath/scriptPath
	return nil
}

func (a *Agent) handleUpgrade(w http.ResponseWriter, r *http.Request) {
	var req model.UpgradeRequest
	if err := readJSONBody(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "bad request"})
		return
	}
	pub := a.getControllerPublicKey()
	if len(pub) == 0 {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "controller public key not pinned"})
		return
	}
	if err := model.VerifyUpgrade(pub, req); err != nil {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "upgrade signature invalid"})
		return
	}
	if err := validateUpgradeRequest(req, a.nodeID()); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	a.mu.Lock()
	if a.upgrading {
		a.mu.Unlock()
		writeJSON(w, http.StatusConflict, map[string]any{"error": "upgrade already in progress"})
		return
	}
	a.upgrading = true
	a.mu.Unlock()
	if err := a.scheduleUpgrade(r.Context(), req); err != nil {
		a.mu.Lock()
		a.upgrading = false
		a.mu.Unlock()
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusAccepted, model.UpgradeResponse{
		Accepted: true, Version: req.Version, Message: "upgrade scheduled, service will restart",
	})
}

func validateStaticFiles(files []model.StaticFile) error {
	if len(files) == 0 {
		return fmt.Errorf("no static files")
	}
	expectedModes := map[string]string{
		configgen.XrayConfigPath:    "0600",
		configgen.HaproxyConfigPath: "0644",
		configgen.ShadowTLSArgsPath: "0600",
		configgen.HaproxyMapPath:    "0644",
	}
	seen := map[string]bool{}
	for _, f := range files {
		wantMode, ok := expectedModes[f.Path]
		if !ok {
			return fmt.Errorf("static path not allowed: %q", f.Path)
		}
		if seen[f.Path] {
			return fmt.Errorf("duplicate static path: %q", f.Path)
		}
		seen[f.Path] = true
		if f.Mode != wantMode {
			return fmt.Errorf("invalid mode for %s: %q (want %s)", f.Path, f.Mode, wantMode)
		}
	}
	return nil
}

func (a *Agent) verifyStaticRequest(req model.StaticRequest) error {
	if strings.TrimSpace(req.Hash) == "" || req.Hash != configgen.HashFiles(req.Files) {
		return fmt.Errorf("static hash mismatch")
	}
	if err := validateStaticFiles(req.Files); err != nil {
		return err
	}
	if err := model.VerifyStatic(a.getControllerPublicKey(), req); err != nil {
		return err
	}
	a.mu.Lock()
	cur := a.st.StaticVersion
	a.mu.Unlock()
	if req.Version < cur {
		return fmt.Errorf("stale static config version %d (current %d)", req.Version, cur)
	}
	return nil
}

func (a *Agent) handlePutStatic(w http.ResponseWriter, r *http.Request) {
	if !a.cfg.ManageStatic {
		writeJSON(w, http.StatusOK, model.StaticResponse{Applied: false, Message: "manage_static disabled"})
		return
	}
	var req model.StaticRequest
	if err := readJSONBody(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "bad request"})
		return
	}
	if err := a.verifyStaticRequest(req); err != nil {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": err.Error()})
		return
	}
	if err := a.applyStatic(r.Context(), req.Files, req.Hash, req.Version); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, model.StaticResponse{Applied: true, Hash: req.Hash})
}

func clampErrorString(s string, max int) string {
	if max <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) > max {
		return string(r[:max]) + "..."
	}
	return s
}

func syncErrorSnippet(b []byte) string {
	s := strings.TrimSpace(string(b))
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	return clampErrorString(s, maxSyncErrSnippet)
}

func syncRemoteIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil {
		return host
	}
	return r.RemoteAddr
}

func (a *Agent) allowSyncRequest(r *http.Request) (bool, int) {
	key := syncRemoteIP(r)
	now := time.Now()
	a.syncRateMu.Lock()
	defer a.syncRateMu.Unlock()
	if a.syncRate == nil {
		a.syncRate = map[string]*syncRateWindow{}
	}
	if len(a.syncRate) > 4096 {
		for k, w := range a.syncRate {
			if now.Sub(w.windowStart) > syncRateWindowDur {
				delete(a.syncRate, k)
			}
		}
		for len(a.syncRate) > 4096 {
			for k := range a.syncRate {
				delete(a.syncRate, k)
				break
			}
		}
	}
	w := a.syncRate[key]
	if w == nil || now.Sub(w.windowStart) >= syncRateWindowDur {
		w = &syncRateWindow{windowStart: now}
		a.syncRate[key] = w
	}
	if w.count >= syncRateLimit {
		retry := int((syncRateWindowDur - now.Sub(w.windowStart)).Seconds())
		if retry < 1 {
			retry = 1
		}
		return false, retry
	}
	w.count++
	return true, 0
}

func (a *Agent) handleSync(w http.ResponseWriter, r *http.Request) {
	if a.selfInactive() {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "node disabled"})
		return
	}
	if ok, retry := a.allowSyncRequest(r); !ok {
		w.Header().Set("Retry-After", strconv.Itoa(retry))
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "too many sync requests"})
		return
	}
	if a.syncSem != nil {
		select {
		case a.syncSem <- struct{}{}:
			defer func() { <-a.syncSem }()
		default:
			writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "too many concurrent sync requests"})
			return
		}
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxSyncBodyBytes)
	body, err := io.ReadAll(r.Body)
	r.Body.Close()
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": "sync body too large"})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "bad request"})
		return
	}
	var req model.SyncRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "bad request"})
		return
	}
	if len(req.Ledger) > maxSyncEntries {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "too many ledger entries"})
		return
	}
	selfID := a.nodeID()
	if req.NodeID <= 0 || req.NodeID == selfID {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden"})
		return
	}
	a.mu.Lock()
	cfg := a.cfgPayload
	a.mu.Unlock()
	if cfg == nil {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden"})
		return
	}
	sender, ok := configNodeByID(cfg, req.NodeID)
	if !ok || sender.Policy.Disabled || sender.SyncPublicKey == "" {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden"})
		return
	}
	pub, err := model.DecodePublicKey(sender.SyncPublicKey)
	if err != nil || model.VerifySyncRequest(pub, req.NodeID, body, r.Header.Get("X-Alloy-Sync-Signature")) != nil {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden"})
		return
	}
	for _, e := range req.Ledger {
		if !ledger.IsValidEntry(e) || e.OriginID != req.NodeID {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid ledger entry"})
			return
		}
	}
	// Peer sync only exchanges the distributed usage ledger. Configuration is
	// accepted exclusively from the Controller API (authenticated with api_token
	// and verified with the pinned Controller public key).
	if a.ledger.Merge(req.Ledger) {
		a.persist()
		a.kickReconcile()
	}
	_, version := a.configSnapshot()
	resp := model.SyncResponse{
		NodeID:        selfID,
		Ledger:        a.ledger.ByOrigin(selfID),
		ConfigVersion: version,
	}
	respBody, err := json.Marshal(resp)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "encode response"})
		return
	}
	sig, err := model.SignSyncResponse(a.syncPriv, selfID, respBody)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "sign response"})
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Alloy-Sync-Signature", sig)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(respBody)
}
func (a *Agent) configSnapshot() (*model.SignedConfig, int64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.ownedConfig == nil || a.cfgPayload == nil {
		return nil, 0
	}
	sc := *a.ownedConfig
	return &sc, a.cfgPayload.Version
}

func (a *Agent) applyStatic(ctx context.Context, files []model.StaticFile, hash string, version int64) error {
	if err := validateStaticFiles(files); err != nil {
		return err
	}
	if strings.TrimSpace(hash) == "" || hash != configgen.HashFiles(files) {
		return fmt.Errorf("static hash mismatch")
	}
	var xrayChanged, haproxyChanged, shadowChanged bool
	for _, f := range files {
		path := a.localPath(f.Path)
		if path == "" {
			return fmt.Errorf("static path not allowed: %q", f.Path)
		}
		path = filepath.Clean(path)
		mode := os.FileMode(0644)
		if m, e := strconv.ParseUint(f.Mode, 8, 32); e == nil {
			mode = os.FileMode(m)
		}
		old, rerr := os.ReadFile(path)
		if rerr == nil && string(old) == f.Content {
			if fi, e := os.Stat(path); e == nil && fi.Mode().Perm() == mode.Perm() {
				continue
			}
		}
		if err := os.MkdirAll(dirOf(path), 0755); err != nil {
			return fmt.Errorf("mkdir %s: %w", dirOf(path), err)
		}
		tmp := path + ".alloy.tmp"
		if err := os.WriteFile(tmp, []byte(f.Content), mode); err != nil {
			return fmt.Errorf("write %s: %w", path, err)
		}
		if err := os.Chmod(tmp, mode); err != nil {
			os.Remove(tmp)
			return fmt.Errorf("chmod %s: %w", path, err)
		}
		if err := os.Rename(tmp, path); err != nil {
			os.Remove(tmp)
			return fmt.Errorf("rename %s: %w", path, err)
		}
		log.Printf("agent: updated static file %s", path)
		switch f.Path {
		case configgen.XrayConfigPath:
			xrayChanged = true
		case configgen.HaproxyConfigPath, configgen.HaproxyMapPath:
			haproxyChanged = true
		case configgen.ShadowTLSArgsPath:
			shadowChanged = true
		}
	}
	var errs []string
	if xrayChanged {
		if err := a.systemctl(ctx, "restart", a.cfg.XrayService); err != nil {
			errs = append(errs, err.Error())
		}
	}
	if haproxyChanged {
		if err := a.systemctl(ctx, "reload", a.cfg.HaproxyService); err != nil {
			if err2 := a.systemctl(ctx, "restart", a.cfg.HaproxyService); err2 != nil {
				errs = append(errs, err2.Error())
			}
		}
	}
	if shadowChanged {
		if err := a.systemctl(ctx, "restart", a.cfg.ShadowTLSService); err != nil {
			errs = append(errs, err.Error())
		}
	}
	a.mu.Lock()
	a.st.StaticHash = hash
	a.st.StaticVersion = version
	a.mu.Unlock()
	if err := a.persist(); err != nil {
		errs = append(errs, "persist state: "+err.Error())
	}
	if xrayChanged {
		select {
		case <-ctx.Done():
		case <-time.After(1500 * time.Millisecond):
		}
		a.kickReconcile()
	}
	if len(errs) > 0 {
		return fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return nil
}

func (a *Agent) localPath(p string) string {
	switch p {
	case configgen.XrayConfigPath:
		if a.cfg.XrayConfigPath != "" {
			return filepath.Clean(a.cfg.XrayConfigPath)
		}
		return p
	case configgen.HaproxyConfigPath:
		if a.cfg.HaproxyConfigPath != "" {
			return filepath.Clean(a.cfg.HaproxyConfigPath)
		}
		return p
	case configgen.HaproxyMapPath:
		if a.cfg.HaproxyConfigPath != "" {
			return filepath.Clean(dirOf(a.cfg.HaproxyConfigPath) + "/alloy-routes.map")
		}
		return p
	case configgen.ShadowTLSArgsPath:
		if a.cfg.ShadowTLSArgsPath != "" {
			return filepath.Clean(a.cfg.ShadowTLSArgsPath)
		}
		return p
	}
	return ""
}

func dirOf(path string) string {
	i := strings.LastIndex(path, "/")
	if i <= 0 {
		return "."
	}
	return path[:i]
}

func (a *Agent) systemctl(ctx context.Context, action, service string) error {
	if service == "" {
		return nil
	}
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, "systemctl", action, service).CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl %s %s: %v: %s", action, service, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// ---- reconcile ----

func (a *Agent) reconcile(ctx context.Context) {
	a.reconcileMu.Lock()
	defer a.reconcileMu.Unlock()

	a.mu.Lock()
	cfg := a.cfgPayload
	draining := a.st.Draining
	a.mu.Unlock()

	now := time.Now()
	desired := a.computeDesired(cfg, draining, now)

	count, ok, msg := a.syncUsers(ctx, desired)
	a.mu.Lock()
	a.lastUserCount = len(desired)
	a.lastXrayOK = ok
	if msg != "" {
		a.lastMessage = msg
	} else if ok {
		a.lastMessage = ""
	}
	a.mu.Unlock()
	_ = count
}

func (a *Agent) computeDesired(cfg *model.ConfigPayload, draining bool, now time.Time) []model.DesiredUser {
	if cfg == nil || draining {
		return nil
	}
	policy, present := configNodePolicy(cfg, a.nodeID())
	if !present || policy.Disabled || policy.ManualDrain {
		return nil
	}
	defaultReset, loc := settingsFor(cfg)
	var out []model.DesiredUser
	for _, u := range cfg.Users {
		if !u.Enabled {
			continue
		}
		if u.ExpiresAt > 0 && now.Unix() > u.ExpiresAt {
			continue
		}
		effReset := u.ResetDay
		if effReset < 1 || effReset > 31 {
			effReset = defaultReset
		}
		start, _ := model.CycleBounds(now, effReset, loc)
		cycle := model.CycleKey(start)
		up, down := a.ledger.SumUserCycle(u.ID, cycle)
		if u.QuotaBytes > 0 {
			q := uint64(u.QuotaBytes)
			if up >= q || down >= q-up {
				continue
			}
		}
		out = append(out, model.DesiredUser{
			UserID:       u.ID,
			Username:     u.Username,
			RealityEmail: model.RealityEmail(u.ID),
			UUID:         u.UUID,
			Flow:         a.cfg.VlessFlow,
			SSEmail:      model.SSEmail(u.ID),
			SSKey:        u.SSKey,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].UserID < out[j].UserID })
	return out
}

func userSpecFingerprint(spec xrayapi.UserSpec) string {
	return spec.Protocol + "|" + spec.UUID + "|" + spec.Flow + "|" + spec.SSKey
}

func appliedUserKey(tag, email string) string { return tag + "|" + email }

func (a *Agent) appliedFingerprint(tag, email string) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.st.AppliedUsers == nil {
		return ""
	}
	return a.st.AppliedUsers[appliedUserKey(tag, email)]
}

func (a *Agent) setAppliedFingerprint(tag, email, fp string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.st.AppliedUsers == nil {
		a.st.AppliedUsers = map[string]string{}
	}
	key := appliedUserKey(tag, email)
	if fp == "" {
		delete(a.st.AppliedUsers, key)
		return
	}
	a.st.AppliedUsers[key] = fp
}

func (a *Agent) syncUsers(ctx context.Context, users []model.DesiredUser) (int, bool, string) {
	reality := map[string]xrayapi.UserSpec{}
	ss := map[string]xrayapi.UserSpec{}
	for _, u := range users {
		reality[u.RealityEmail] = xrayapi.UserSpec{
			Email: u.RealityEmail, Protocol: xrayapi.ProtoVLESS, UUID: u.UUID, Flow: u.Flow,
		}
		ss[u.SSEmail] = xrayapi.UserSpec{
			Email: u.SSEmail, Protocol: xrayapi.ProtoSS2022, SSKey: u.SSKey,
		}
	}
	type syncJob struct {
		tag     string
		desired map[string]xrayapi.UserSpec
	}
	var jobs []syncJob
	if strings.TrimSpace(a.cfg.VlessInboundTag) != "" {
		jobs = append(jobs, syncJob{tag: a.cfg.VlessInboundTag, desired: reality})
	}
	if a.cfg.ManageSS {
		jobs = append(jobs, syncJob{tag: model.SSInboundTag, desired: ss})
	}
	var msgs []string
	ok := true
	stateChanged := false
	for _, job := range jobs {
		callCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
		actual, err := a.backend.ListUsers(callCtx, job.tag)
		cancel()
		if err != nil {
			ok = false
			msgs = append(msgs, fmt.Sprintf("list %s: %v", job.tag, err))
			continue
		}
		actualSet := map[string]bool{}
		for _, email := range actual {
			actualSet[email] = true
			if _, want := job.desired[email]; !want {
				rctx, rcancel := context.WithTimeout(ctx, 5*time.Second)
				err := a.backend.RemoveUser(rctx, job.tag, email)
				rcancel()
				if err != nil && !xrayapi.IsNotFound(err) {
					msgs = append(msgs, fmt.Sprintf("remove %s/%s: %v", job.tag, email, err))
					ok = false
				} else if a.appliedFingerprint(job.tag, email) != "" {
					a.setAppliedFingerprint(job.tag, email, "")
					stateChanged = true
				}
			}
		}
		for email, spec := range job.desired {
			fp := userSpecFingerprint(spec)
			if actualSet[email] && a.appliedFingerprint(job.tag, email) == fp {
				continue
			}
			// Credentials changed (e.g. UUID/SSKey rotated) or the applied
			// fingerprint is unknown: remove the old user and add the new one.
			if actualSet[email] {
				rctx, rcancel := context.WithTimeout(ctx, 5*time.Second)
				err := a.backend.RemoveUser(rctx, job.tag, email)
				rcancel()
				if err != nil && !xrayapi.IsNotFound(err) {
					msgs = append(msgs, fmt.Sprintf("remove %s/%s before update: %v", job.tag, email, err))
					ok = false
					continue
				}
			}
			actx, acancel := context.WithTimeout(ctx, 5*time.Second)
			err := a.backend.AddUser(actx, job.tag, spec)
			acancel()
			if xrayapi.IsAlreadyExists(err) {
				// Stale listing: replace it once so the new credentials win.
				rctx, rcancel := context.WithTimeout(ctx, 5*time.Second)
				rerr := a.backend.RemoveUser(rctx, job.tag, email)
				rcancel()
				if rerr != nil && !xrayapi.IsNotFound(rerr) {
					msgs = append(msgs, fmt.Sprintf("remove %s/%s retry: %v", job.tag, email, rerr))
					ok = false
					continue
				}
				actx, acancel = context.WithTimeout(ctx, 5*time.Second)
				err = a.backend.AddUser(actx, job.tag, spec)
				acancel()
			}
			if err != nil {
				msgs = append(msgs, fmt.Sprintf("add %s/%s: %v", job.tag, email, err))
				ok = false
				continue
			}
			if a.appliedFingerprint(job.tag, email) != fp {
				a.setAppliedFingerprint(job.tag, email, fp)
				stateChanged = true
			}
		}
	}
	if stateChanged {
		a.persist()
	}
	msg := ""
	if len(msgs) > 0 {
		msg = strings.Join(msgs, "; ")
	}
	return len(users), ok, msg
}

// ---- stats & node quota guard ----

func applyBillingFactor(v int64, factorPct int) uint64 {
	if v <= 0 {
		return 0
	}
	if factorPct <= 0 {
		factorPct = 100
	}
	val := uint64(v)
	f := uint64(factorPct)
	maxU64 := ^uint64(0)
	if f == 0 || val > maxU64/f {
		return ledger.MaxCounterValue
	}
	res := (val * f) / 100
	if res > ledger.MaxCounterValue {
		return ledger.MaxCounterValue
	}
	return res
}

func (a *Agent) collectStats(ctx context.Context) {
	callCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	sys, sysErr := a.backend.SysStats(callCtx)
	var stats map[string]model.UserUsage
	var statsErr error
	if sysErr == nil {
		stats, statsErr = a.backend.UserStats(callCtx)
	}
	cancel()
	if sysErr != nil || statsErr != nil {
		err := sysErr
		if err == nil {
			err = statsErr
		}
		a.mu.Lock()
		a.lastXrayOK = false
		a.lastMessage = "xray stats: " + err.Error()
		a.mu.Unlock()
		return
	}

	now := time.Now()
	a.mu.Lock()
	cfg := a.cfgPayload
	epoch := a.st.Epoch
	billingFactor := policyForNode(cfg, a.nodeIDLocked()).EffectiveUserBillingFactor()
	if a.st.StatsInit && a.st.LastUptime > 0 && sys.Uptime < a.st.LastUptime {
		a.st.LastStats = map[string]model.UserUsage{}
	}
	defaultReset, loc := settingsFor(cfg)
	resetByUser := map[int64]int{}
	if cfg != nil {
		for _, u := range cfg.Users {
			resetByUser[u.ID] = u.ResetDay
		}
	}
	changed := false
	if !a.st.StatsInit {
		a.st.StatsInit = true
		a.st.LastStats = map[string]model.UserUsage{}
		for email, cur := range stats {
			a.st.LastStats[email] = cur
		}
	} else {
		for email, cur := range stats {
			prev := a.st.LastStats[email]
			up := cur.Uplink - prev.Uplink
			if up < 0 {
				up = cur.Uplink
			}
			down := cur.Downlink - prev.Downlink
			if down < 0 {
				down = cur.Downlink
			}
			if up > 0 || down > 0 {
				m := emailRe.FindStringSubmatch(email)
				if m != nil {
					uid, err := strconv.ParseInt(m[1], 10, 64)
					if err == nil {
						proto := "reality"
						if m[2] == "ss" {
							proto = "shadowsocks"
						}
						effReset := resetByUser[uid]
						if effReset < 1 || effReset > 31 {
							effReset = defaultReset
						}
						start, _ := model.CycleBounds(now, effReset, loc)
						billedUp := applyBillingFactor(up, billingFactor)
						billedDown := applyBillingFactor(down, billingFactor)
						a.ledger.AddDelta(a.nodeIDLocked(), epoch, uid, model.CycleKey(start), proto, billedUp, billedDown)
						changed = true
					}
				}
			}
			a.st.LastStats[email] = cur
		}
	}
	a.st.LastUptime = sys.Uptime
	a.lastXrayOK = true
	a.mu.Unlock()

	a.persist()
	if changed {
		a.kickReconcile()
	}
}

func (a *Agent) updateNICGuard(ctx context.Context) {
	rx, tx, err := readNIC(procNetDevPath)
	if err != nil {
		return
	}
	now := time.Now()
	a.mu.Lock()
	cfg := a.cfgPayload
	policy := policyForNode(cfg, a.nodeIDLocked())
	defaultReset, loc := settingsFor(cfg)

	var dRx, dTx uint64
	if a.st.LastNIC == nil {
		a.st.LastNIC = &NICCounter{Rx: rx, Tx: tx}
	} else {
		if rx >= a.st.LastNIC.Rx {
			dRx = rx - a.st.LastNIC.Rx
		} else {
			dRx = rx
		}
		if tx >= a.st.LastNIC.Tx {
			dTx = tx - a.st.LastNIC.Tx
		} else {
			dTx = tx
		}
		a.st.LastNIC.Rx, a.st.LastNIC.Tx = rx, tx
	}

	resetDay := policy.ProviderResetDay
	if resetDay < 1 || resetDay > 31 {
		resetDay = defaultReset
	}
	resetTime := policy.ProviderResetTime
	if resetTime == "" {
		resetTime = "00:00"
	}
	start, _ := model.ProviderCycleBounds(now, resetDay, resetTime, loc)
	cycleKey := strconv.FormatInt(start.Unix(), 10)
	if a.st.NodeQuotaCycle != cycleKey {
		a.st.NodeQuotaCycle = cycleKey
		a.st.NodeQuotaRx = 0
		a.st.NodeQuotaTx = 0
	}
	a.st.NodeQuotaRx += dRx
	a.st.NodeQuotaTx += dTx

	counted := countedBytes(policy.ProviderCountMode, a.st.NodeQuotaRx, a.st.NodeQuotaTx)
	drained := false
	if policy.ProviderQuotaBytes > 0 {
		pct := policy.ProviderDrainPercent
		if pct <= 0 {
			pct = 90
		}
		if pct > 100 {
			pct = 100
		}
		threshold := uint64(policy.ProviderQuotaBytes) * uint64(pct) / 100
		drained = counted >= threshold
	}
	drainChanged := drained != a.st.Draining
	a.st.Draining = drained
	a.mu.Unlock()

	a.persist()
	if drainChanged {
		log.Printf("agent: node quota drain=%v counted=%d quota=%d", drained, counted, policy.ProviderQuotaBytes)
		a.kickReconcile()
	}
}

// ---- peer sync ----

func (a *Agent) syncPeers(ctx context.Context) {
	a.mu.Lock()
	var cfg *model.ConfigPayload
	if a.cfgPayload != nil {
		cfgCopy := *a.cfgPayload
		cfg = &cfgCopy
	}
	a.mu.Unlock()
	if cfg == nil {
		return
	}
	snap := a.ledger.ByOrigin(a.nodeID())
	merged := false
	selfID := a.nodeID()
	if selfID == 0 || a.selfInactive() {
		return
	}
	for _, peer := range cfg.Nodes {
		if peer.ID == selfID || peer.Policy.Disabled || strings.TrimSpace(peer.APIURL) == "" || peer.SyncPublicKey == "" {
			continue
		}
		url := strings.TrimRight(peer.APIURL, "/") + "/v1/sync"
		body, _ := json.Marshal(model.SyncRequest{NodeID: selfID, Ledger: snap})
		sig, sigErr := model.SignSyncRequest(a.syncPriv, selfID, body)
		if sigErr != nil {
			a.logThrottled("sync-sign-"+strconv.FormatInt(peer.ID, 10), 30*time.Second, "agent: sign sync request: %v", sigErr)
			continue
		}
		a.updatePeerStatus(peer, func(ps *model.PeerSyncStatus) { ps.LastAttempt = time.Now().Unix() })
		reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, url, bytes.NewReader(body))
		if err == nil {
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Alloy-Sync-Signature", sig)
		}
		var resp *http.Response
		if err == nil {
			resp, err = a.httpc.Do(req)
		}
		if err != nil {
			cancel()
			errText := err.Error()
			a.updatePeerStatus(peer, func(ps *model.PeerSyncStatus) { ps.OK = false; ps.LastError = errText })
			a.logThrottled("sync-"+strconv.FormatInt(peer.ID, 10), 30*time.Second, "agent: sync peer %d: %v", peer.ID, err)
			continue
		}
		rawResp, readErr := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
		resp.Body.Close()
		cancel()
		if resp.StatusCode != 200 || readErr != nil {
			snippet := syncErrorSnippet(rawResp)
			a.logThrottled("sync-"+strconv.FormatInt(peer.ID, 10), 30*time.Second, "agent: sync peer %d: status=%d read=%v body=%s", peer.ID, resp.StatusCode, readErr, snippet)
			errText := fmt.Sprintf("status=%d", resp.StatusCode)
			if snippet != "" {
				errText += " body=" + snippet
			}
			a.updatePeerStatus(peer, func(ps *model.PeerSyncStatus) { ps.OK = false; ps.LastError = errText })
			continue
		}
		peerPub, keyErr := model.DecodePublicKey(peer.SyncPublicKey)
		if keyErr == nil {
			keyErr = model.VerifySyncResponse(peerPub, peer.ID, rawResp, resp.Header.Get("X-Alloy-Sync-Signature"))
		}
		if keyErr != nil {
			a.logThrottled("sync-verify-"+strconv.FormatInt(peer.ID, 10), 30*time.Second, "agent: sync peer %d response verify: %v", peer.ID, keyErr)
			a.updatePeerStatus(peer, func(ps *model.PeerSyncStatus) { ps.OK = false; ps.LastError = "response signature: " + keyErr.Error() })
			continue
		}
		var sr model.SyncResponse
		if err := json.Unmarshal(rawResp, &sr); err != nil || sr.NodeID != peer.ID {
			a.logThrottled("sync-decode-"+strconv.FormatInt(peer.ID, 10), 30*time.Second, "agent: sync peer %d decode: err=%v node=%d", peer.ID, err, sr.NodeID)
			a.updatePeerStatus(peer, func(ps *model.PeerSyncStatus) { ps.OK = false; ps.LastError = "decode response" })
			continue
		}
		// Only accept ledger entries that belong to this peer's origin.
		filtered := make([]model.CounterEntry, 0, len(sr.Ledger))
		for _, e := range sr.Ledger {
			if e.OriginID == peer.ID && ledger.IsValidEntry(e) {
				filtered = append(filtered, e)
			}
		}
		if a.ledger.Merge(filtered) {
			merged = true
		}
		a.updatePeerStatus(peer, func(ps *model.PeerSyncStatus) {
			ps.OK = true
			ps.LastSuccess = time.Now().Unix()
			ps.LastError = ""
			ps.PeerConfigVersion = sr.ConfigVersion
			ps.PeerLedgerEntries = len(filtered)
			ps.PeerLedgerDigest = ledger.DigestEntries(filtered)
		})
	}
	if merged {
		a.persist()
		a.kickReconcile()
	}
}

// ---- host metrics ----

func readNIC(path string) (rx, tx uint64, err error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, 0, err
	}
	lines := strings.Split(string(b), "\n")
	for i, line := range lines {
		if i < 2 {
			continue
		}
		idx := strings.Index(line, ":")
		if idx < 0 {
			continue
		}
		name := strings.TrimSpace(line[:idx])
		if name == "lo" || name == "" {
			continue
		}
		fields := strings.Fields(line[idx+1:])
		if len(fields) < 9 {
			continue
		}
		r, err1 := strconv.ParseUint(fields[0], 10, 64)
		t, err2 := strconv.ParseUint(fields[8], 10, 64)
		if err1 != nil || err2 != nil {
			continue
		}
		rx += r
		tx += t
	}
	return rx, tx, nil
}

func readLoad1() (float64, error) {
	b, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return 0, err
	}
	fields := strings.Fields(string(b))
	if len(fields) == 0 {
		return 0, fmt.Errorf("empty loadavg")
	}
	return strconv.ParseFloat(fields[0], 64)
}

func readMem() (total, used uint64, err error) {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, 0, err
	}
	var avail uint64
	for _, line := range strings.Split(string(b), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		v, e := strconv.ParseUint(fields[1], 10, 64)
		if e != nil {
			continue
		}
		switch fields[0] {
		case "MemTotal:":
			total = v * 1024
		case "MemAvailable:":
			avail = v * 1024
		}
	}
	if total > avail {
		used = total - avail
	}
	return total, used, nil
}
