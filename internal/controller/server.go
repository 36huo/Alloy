package controller

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"alloy/internal/ledger"
	"alloy/internal/model"
	"alloy/internal/store"
)

const sessionCookie = "alloy_session"

type Server struct {
	store   *store.Store
	mux     *http.ServeMux
	version string

	usage        *ledger.Ledger
	httpc        *http.Client
	pollInterval time.Duration
	cfgMu        sync.Mutex

	logMu    sync.Mutex
	lastLogs map[string]time.Time

	releaseBase string

	signingPriv ed25519.PrivateKey
	signingPub  ed25519.PublicKey

	loginMu       sync.Mutex
	loginFailures map[string]*loginAttempt
}

type ctxKey string

const (
	ctxAdmin ctxKey = "admin"
	ctxUser  ctxKey = "user"
)

func NewServer(st *store.Store, version string) *Server {
	s := &Server{
		store:        st,
		mux:          http.NewServeMux(),
		version:      version,
		usage:        ledger.New(),
		httpc:        &http.Client{Timeout: 8 * time.Second},
		pollInterval: 10 * time.Second,
		lastLogs:     map[string]time.Time{},
		releaseBase:  "https://github.com/36huo/Alloy/releases/download",
	}
	if _, err := st.EnsureClusterSecret(randToken); err != nil {
		log.Printf("controller: ensure cluster secret: %v", err)
	}
	if st.ConfigVersion() == 0 {
		_ = st.SetConfigVersion(1)
	}
	if err := s.initSigningKey(); err != nil {
		log.Fatalf("controller: init signing key: %v", err)
	}
	s.routes()
	return s
}

func (s *Server) initSigningKey() error {
	stored, err := s.store.GetSetting("controller_signing_key")
	if err != nil {
		return err
	}
	if stored == "" {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		seed := base64.StdEncoding.EncodeToString(priv.Seed())
		if err := s.store.SetSetting("controller_signing_key", seed); err != nil {
			return err
		}
		s.signingPriv = priv
		s.signingPub = pub
		return nil
	}
	seed, err := base64.StdEncoding.DecodeString(stored)
	if err != nil || len(seed) != ed25519.SeedSize {
		return fmt.Errorf("invalid controller_signing_key")
	}
	s.signingPriv = ed25519.NewKeyFromSeed(seed)
	s.signingPub = s.signingPriv.Public().(ed25519.PublicKey)
	return nil
}

func (s *Server) signingPublicKeyB64() string {
	return model.EncodePublicKey(s.signingPub)
}

func (s *Server) Handler() http.Handler { return s.mux }

func (s *Server) SetPollInterval(d time.Duration) {
	if d > 0 {
		s.pollInterval = d
	}
}

func (s *Server) SetReleaseBase(v string) {
	if v = strings.TrimSpace(v); v != "" {
		s.releaseBase = strings.TrimRight(v, "/")
	}
}

func (s *Server) logThrottled(key string, dur time.Duration, format string, args ...any) {
	s.logMu.Lock()
	defer s.logMu.Unlock()
	if t, ok := s.lastLogs[key]; ok && time.Since(t) < dur {
		return
	}
	s.lastLogs[key] = time.Now()
	log.Printf(format, args...)
}

func (s *Server) routes() {
	s.mux.HandleFunc("POST /api/login", s.handleLogin)
	s.mux.HandleFunc("POST /api/logout", s.handleLogout)
	s.mux.HandleFunc("GET /api/me", s.handleMe)

	s.mux.HandleFunc("GET /api/overview", s.requireAdmin(s.handleOverview))
	s.mux.HandleFunc("GET /api/nodes", s.requireAdmin(s.handleListNodes))
	s.mux.HandleFunc("POST /api/nodes", s.requireAdmin(s.handleCreateNode))
	s.mux.HandleFunc("GET /api/nodes/{id}", s.requireAdmin(s.handleGetNode))
	s.mux.HandleFunc("PUT /api/nodes/{id}", s.requireAdmin(s.handleUpdateNode))
	s.mux.HandleFunc("DELETE /api/nodes/{id}", s.requireAdmin(s.handleDeleteNode))
	s.mux.HandleFunc("GET /api/nodes/{id}/bundle", s.requireAdmin(s.handleNodeBundle))
	s.mux.HandleFunc("POST /api/nodes/{id}/drain", s.requireAdmin(s.handleNodeDrain))
	s.mux.HandleFunc("POST /api/nodes/{id}/upgrade", s.requireAdmin(s.handleNodeUpgrade))
	s.mux.HandleFunc("GET /api/users", s.requireAdmin(s.handleListUsers))
	s.mux.HandleFunc("POST /api/users", s.requireAdmin(s.handleCreateUser))
	s.mux.HandleFunc("GET /api/users/{id}", s.requireAdmin(s.handleGetUser))
	s.mux.HandleFunc("PUT /api/users/{id}", s.requireAdmin(s.handleUpdateUser))
	s.mux.HandleFunc("DELETE /api/users/{id}", s.requireAdmin(s.handleDeleteUser))
	s.mux.HandleFunc("POST /api/users/{id}/reset-credentials", s.requireAdmin(s.handleResetUserCredentials))
	s.mux.HandleFunc("POST /api/users/batch", s.requireAdmin(s.handleBatchUpdateUsers))
	s.mux.HandleFunc("GET /api/stats/daily", s.requireAdmin(s.handleDailyStats))
	s.mux.HandleFunc("GET /api/settings", s.requireAdmin(s.handleGetSettings))
	s.mux.HandleFunc("PUT /api/settings", s.requireAdmin(s.handleUpdateSettings))
	s.mux.HandleFunc("GET /api/templates", s.requireAdmin(s.handleAdminGetTemplates))
	s.mux.HandleFunc("PUT /api/templates", s.requireAdmin(s.handleAdminPutTemplates))

	// user self-service
	s.mux.HandleFunc("POST /api/user/login", s.handleUserLogin)
	s.mux.HandleFunc("POST /api/user/logout", s.handleUserLogout)
	s.mux.HandleFunc("GET /api/user/me", s.requireUser(s.handleUserMe))
	s.mux.HandleFunc("GET /api/user/usage", s.requireUser(s.handleUserUsage))
	s.mux.HandleFunc("GET /api/user/template", s.requireUser(s.handleUserGetTemplate))
	s.mux.HandleFunc("PUT /api/user/template", s.requireUser(s.handleUserPutTemplate))
	s.mux.HandleFunc("POST /api/user/subscription/renew", s.requireUser(s.handleUserSubRenew))
	s.mux.HandleFunc("POST /api/user/subscription/rotate", s.requireUser(s.handleUserSubRotate))
	s.mux.HandleFunc("PUT /api/user/subscription/ua", s.requireUser(s.handleUserSubSetUA))

	s.mux.HandleFunc("GET /api/sub/{token}/clash", s.handleSubClash)
	s.mux.HandleFunc("GET /api/sub/{token}/surge", s.handleSubSurge)
	s.mux.HandleFunc("GET /api/sub/{token}/v2rayn", s.handleSubV2rayn)
	s.mux.HandleFunc("GET /api/sub/{token}/singbox", s.handleSubSingbox)
	s.mux.HandleFunc("GET /api/sub/{token}/links", s.handleSubLinks)
	s.mux.HandleFunc("GET /user", s.handleUserIndex)
	s.mux.HandleFunc("GET /user/", s.handleUserIndex)

	s.mux.HandleFunc("GET /", s.handleIndex)
}

func (s *Server) requireAdmin(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		a := s.currentAdmin(r)
		if a == nil {
			writeErr(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		h(w, r.WithContext(contextWithValue(r.Context(), ctxAdmin, a)))
	}
}

func adminFrom(r *http.Request) *store.Admin {
	a, _ := r.Context().Value(ctxAdmin).(*store.Admin)
	return a
}

func (s *Server) currentAdmin(r *http.Request) *store.Admin {
	c, err := r.Cookie(sessionCookie)
	if err != nil || c.Value == "" {
		return nil
	}
	aid, exp, err := s.store.GetSession(c.Value)
	if err != nil || aid == 0 || time.Now().Unix() > exp {
		return nil
	}
	a, _ := s.store.GetAdminByID(aid)
	return a
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad request")
		return
	}
	username := strings.TrimSpace(req.Username)
	if blocked, retry := s.loginBlocked("admin", username); blocked {
		writeTooManyAttempts(w, retry)
		return
	}
	a, err := s.store.GetAdminByUsername(username)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	hash := ""
	if a != nil {
		hash = a.PasswordHash
	}
	if a == nil || !checkPasswordOrDummy(hash, req.Password) {
		s.recordLoginFailure("admin", username)
		writeErr(w, http.StatusUnauthorized, "管理员用户名或密码错误")
		return
	}
	s.clearLoginFailures("admin", username)
	token := randToken(32)
	exp := time.Now().Add(7 * 24 * time.Hour).Unix()
	if err := s.store.CreateSession(token, a.ID, exp); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Expires:  time.Unix(exp, 0),
	})
	writeJSON(w, http.StatusOK, map[string]any{"username": a.Username})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil && c.Value != "" {
		_ = s.store.DeleteSession(c.Value)
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	a := s.currentAdmin(r)
	if a == nil {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"username": a.Username, "version": s.version})
}

func (s *Server) bumpConfigVersion() {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	if _, err := s.store.BumpConfigVersion(); err != nil {
		log.Printf("controller: bump config version: %v", err)
	}
}

func (s *Server) buildSignedConfig() (model.SignedConfig, *model.ConfigPayload, error) {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	version := s.store.ConfigVersion()
	if version == 0 {
		version = 1
		_ = s.store.SetConfigVersion(version)
	}
	users, err := s.store.ListUsers()
	if err != nil {
		return model.SignedConfig{}, nil, err
	}
	nodes, err := s.store.ListNodes()
	if err != nil {
		return model.SignedConfig{}, nil, err
	}
	tz, _ := s.store.GetSetting("timezone")
	if tz == "" {
		tz = "Asia/Shanghai"
	}
	payload := model.ConfigPayload{
		Version: version,
		Settings: model.ConfigSettings{
			DefaultResetDay: s.store.DefaultResetDay(),
			Timezone:        tz,
		},
	}
	for _, u := range users {
		payload.Users = append(payload.Users, model.ConfigUser{
			ID: u.ID, Username: u.Username, UUID: u.UUID, SSKey: u.SSKey, Enabled: u.Enabled,
			QuotaBytes: u.QuotaBytes, ResetDay: u.ResetDay, ExpiresAt: u.ExpiresAt,
		})
	}
	for _, n := range nodes {
		payload.Nodes = append(payload.Nodes, model.ConfigNode{
			ID: n.ID, Name: n.Name, APIURL: n.APIURL, SyncPublicKey: n.SyncPublicKey, Policy: n.Policy(),
		})
	}
	sc, err := model.SignConfig(s.signingPriv, payload)
	if err != nil {
		return model.SignedConfig{}, nil, err
	}
	return sc, &payload, nil
}

// buildRevocationConfig builds a signed per-node revocation payload with no
// users and no peer nodes. It works with both current and older agents (empty
// users => remove all users; empty nodes => stop peer sync).
func (s *Server) buildRevocationConfig(version, nodeID int64) (model.SignedConfig, error) {
	tz, _ := s.store.GetSetting("timezone")
	if tz == "" {
		tz = "Asia/Shanghai"
	}
	payload := model.ConfigPayload{
		Version:      version,
		RevokeNodeID: nodeID,
		Settings: model.ConfigSettings{
			DefaultResetDay: s.store.DefaultResetDay(),
			Timezone:        tz,
		},
		Users: []model.ConfigUser{},
		Nodes: []model.ConfigNode{},
	}
	return model.SignConfig(s.signingPriv, payload)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"error": msg})
}

func readJSON(r *http.Request, v any) error {
	defer r.Body.Close()
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	if err := dec.Decode(v); err != nil {
		if errors.Is(err, io.EOF) {
			return nil
		}
		return err
	}
	return nil
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(fmt.Sprintf("crypto/rand failed: %v", err))
	}
	return b
}

func randToken(n int) string { return base64.RawURLEncoding.EncodeToString(randBytes(n)) }

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func newUUIDv4() string {
	b := randBytes(16)
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
