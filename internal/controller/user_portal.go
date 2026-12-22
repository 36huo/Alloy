package controller

import (
	"net/http"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/bcrypt"

	"alloy/internal/model"
)

const userSessionCookie = "alloy_user_session"

func (s *Server) currentUser(r *http.Request) *model.User {
	c, err := r.Cookie(userSessionCookie)
	if err != nil || c.Value == "" {
		return nil
	}
	uid, exp, err := s.store.GetUserSession(c.Value)
	if err != nil || uid == 0 || time.Now().Unix() > exp {
		return nil
	}
	u, _ := s.store.GetUser(uid)
	return u
}

func (s *Server) requireUser(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u := s.currentUser(r)
		if u == nil {
			writeErr(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		h(w, r.WithContext(contextWithValue(r.Context(), ctxUser, u)))
	}
}

func userFrom(r *http.Request) *model.User {
	u, _ := r.Context().Value(ctxUser).(*model.User)
	return u
}

func (s *Server) handleUserLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad request")
		return
	}
	u, err := s.store.GetUserByUsername(strings.TrimSpace(req.Username))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if u == nil || u.PasswordHash == "" || bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(req.Password)) != nil {
		writeErr(w, http.StatusUnauthorized, "用户名或密码错误")
		return
	}
	token := randToken(32)
	exp := time.Now().Add(7 * 24 * time.Hour).Unix()
	if err := s.store.CreateUserSession(token, u.ID, exp); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     userSessionCookie,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Expires:  time.Unix(exp, 0),
	})
	writeJSON(w, http.StatusOK, map[string]any{"username": u.Username})
}

func (s *Server) handleUserLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(userSessionCookie); err == nil && c.Value != "" {
		_ = s.store.DeleteUserSession(c.Value)
	}
	http.SetCookie(w, &http.Cookie{Name: userSessionCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) userViewFor(u *model.User, now time.Time) (model.UserView, string) {
	defReset := s.store.DefaultResetDay()
	loc := s.store.Timezone()
	effReset := u.ResetDay
	if effReset < 1 || effReset > 31 {
		effReset = defReset
	}
	start, next := model.CycleBounds(now, effReset, loc)
	cycle := model.CycleKey(start)
	up, down := s.usage.SumUserCycle(u.ID, cycle)
	usedUp, usedDown := int64(up), int64(down)
	used := usedUp + usedDown
	reason := ""
	if !u.Enabled {
		reason = "disabled"
	} else if u.ExpiresAt > 0 && now.Unix() > u.ExpiresAt {
		reason = "expired"
	} else if u.QuotaBytes > 0 && used >= u.QuotaBytes {
		reason = "quota_exceeded"
	}
	view := model.UserView{
		User:              *u,
		UsedBytes:         used,
		UsedUplink:        usedUp,
		UsedDownlink:      usedDown,
		CycleStart:        start.Unix(),
		NextReset:         next.Unix(),
		EffectiveResetDay: effReset,
		Blocked:           reason != "",
		BlockReason:       reason,
	}
	return view, cycle
}

type subInfo struct {
	ClashPath  string `json:"clash_path"`
	SurgePath  string `json:"surge_path"`
	V2raynPath string `json:"v2rayn_path"`
	ExpiresAt  int64  `json:"expires_at"`
	Active     bool   `json:"active"`
	TTLSeconds int64  `json:"ttl_seconds"`
	UAFilter   string `json:"ua_filter"`
}

func subInfoFor(u *model.User, now int64) subInfo {
	if u.SubToken == "" {
		return subInfo{TTLSeconds: model.SubscriptionTTL, UAFilter: u.SubUAFilter}
	}
	return subInfo{
		ClashPath:  "/api/sub/" + u.SubToken + "/clash",
		SurgePath:  "/api/sub/" + u.SubToken + "/surge",
		V2raynPath: "/api/sub/" + u.SubToken + "/v2rayn",
		ExpiresAt:  u.SubExpiresAt,
		Active:     u.SubExpiresAt > now && u.Enabled && (u.ExpiresAt == 0 || now < u.ExpiresAt),
		TTLSeconds: model.SubscriptionTTL,
		UAFilter:   u.SubUAFilter,
	}
}

func (s *Server) handleUserMe(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	now := time.Now()
	view, _ := s.userViewFor(u, now)
	writeJSON(w, http.StatusOK, map[string]any{
		"view":         view,
		"subscription": subInfoFor(u, now.Unix()),
		"server_time":  now.Unix(),
	})
}

type nodeUsageView struct {
	NodeID    int64                      `json:"node_id"`
	NodeName  string                     `json:"node_name"`
	Online    bool                       `json:"online"`
	Drained   bool                       `json:"drained"`
	Uplink    int64                      `json:"uplink"`
	Downlink  int64                      `json:"downlink"`
	Total     int64                      `json:"total"`
	Protocols map[string]model.UserUsage `json:"protocols"`
}

func (s *Server) handleUserUsage(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	now := time.Now()
	view, cycle := s.userViewFor(u, now)
	byNode := s.usage.SumUserCycleByNode(u.ID, cycle)
	nodes, err := s.store.ListNodes()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	statuses, _ := s.store.ListNodeStatuses()
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].ID < nodes[j].ID })
	seen := map[int64]bool{}
	list := make([]nodeUsageView, 0, len(nodes))
	for _, n := range nodes {
		seen[n.ID] = true
		nv := nodeUsageView{NodeID: n.ID, NodeName: n.Name, Protocols: map[string]model.UserUsage{}}
		if st, ok := statuses[n.ID]; ok {
			nv.Online = now.Unix()-st.LastSeen <= 60
			nv.Drained = st.Drained
		}
		for proto, usage := range byNode[n.ID] {
			nv.Protocols[proto] = usage
			nv.Uplink += usage.Uplink
			nv.Downlink += usage.Downlink
		}
		nv.Total = nv.Uplink + nv.Downlink
		list = append(list, nv)
	}
	// Include ledger origins for nodes that no longer exist so usage is not hidden.
	for nodeID, protos := range byNode {
		if seen[nodeID] {
			continue
		}
		nv := nodeUsageView{NodeID: nodeID, NodeName: "node-" + itoa(nodeID) + " (已删除)", Protocols: map[string]model.UserUsage{}}
		for proto, usage := range protos {
			nv.Protocols[proto] = usage
			nv.Uplink += usage.Uplink
			nv.Downlink += usage.Downlink
		}
		nv.Total = nv.Uplink + nv.Downlink
		list = append(list, nv)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"cycle_start":   view.CycleStart,
		"next_reset":    view.NextReset,
		"used_bytes":    view.UsedBytes,
		"used_uplink":   view.UsedUplink,
		"used_downlink": view.UsedDownlink,
		"quota_bytes":   view.QuotaBytes,
		"blocked":       view.Blocked,
		"block_reason":  view.BlockReason,
		"nodes":         list,
		"server_time":   now.Unix(),
	})
}

func (s *Server) handleUserSubRenew(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	now := time.Now().Unix()
	if !u.Enabled {
		writeErr(w, http.StatusForbidden, "account disabled")
		return
	}
	if u.ExpiresAt > 0 && now > u.ExpiresAt {
		writeErr(w, http.StatusForbidden, "account expired")
		return
	}
	token := u.SubToken
	rotated := false
	if token == "" {
		token = randToken(24)
		rotated = true
	}
	expires := now + model.SubscriptionTTL
	if err := s.store.UpdateUserSubscription(u.ID, token, expires); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	u.SubToken = token
	u.SubExpiresAt = expires
	info := subInfoFor(u, now)
	writeJSON(w, http.StatusOK, map[string]any{"subscription": info, "rotated": rotated})
}

func (s *Server) handleUserSubRotate(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	now := time.Now().Unix()
	if !u.Enabled || (u.ExpiresAt > 0 && now > u.ExpiresAt) {
		writeErr(w, http.StatusForbidden, "account disabled or expired")
		return
	}
	token := randToken(24)
	expires := now + model.SubscriptionTTL
	if err := s.store.UpdateUserSubscription(u.ID, token, expires); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	u.SubToken = token
	u.SubExpiresAt = expires
	writeJSON(w, http.StatusOK, map[string]any{"subscription": subInfoFor(u, now)})
}

func (s *Server) handleUserSubSetUA(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	var req struct {
		UAFilter string `json:"ua_filter"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad request")
		return
	}
	filter := normalizeUAFilter(req.UAFilter)
	if filter == "" {
		writeErr(w, http.StatusBadRequest, "ua_filter cannot be empty")
		return
	}
	if utf8.RuneCountInString(filter) < 8 {
		writeErr(w, http.StatusBadRequest, "ua_filter must be at least 8 characters")
		return
	}
	if len(filter) > 1024 {
		writeErr(w, http.StatusBadRequest, "ua_filter too long (max 1024 characters)")
		return
	}
	if len(splitUAFilter(filter)) > 20 {
		writeErr(w, http.StatusBadRequest, "too many user-agent entries (max 20)")
		return
	}
	if err := s.store.UpdateUserSubUAFilter(u.ID, filter); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	u.SubUAFilter = filter
	writeJSON(w, http.StatusOK, map[string]any{"subscription": subInfoFor(u, time.Now().Unix())})
}

func (s *Server) handleUserGetTemplate(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	defClash, defSurge, _, _ := s.effectiveDefaultTemplates()
	writeJSON(w, http.StatusOK, map[string]any{
		"clash_template":         u.ClashTemplate,
		"surge_template":         u.SurgeTemplate,
		"default_clash_template": defClash,
		"default_surge_template": defSurge,
		"clash_placeholders":     []string{"{{PROXIES}}", "{{PROXY_NAMES}}"},
		"surge_placeholders":     []string{"{{MANAGED_CONFIG}}", "{{PROXY_LINES}}", "{{PROXY_NAMES}}"},
	})
}

func (s *Server) handleAdminGetTemplates(w http.ResponseWriter, r *http.Request) {
	defClash, defSurge, clashCustom, surgeCustom := s.effectiveDefaultTemplates()
	writeJSON(w, http.StatusOK, map[string]any{
		"clash_template":         defClash,
		"surge_template":         defSurge,
		"builtin_clash_template": defaultClashTemplate,
		"builtin_surge_template": defaultSurgeTemplate,
		"clash_is_custom":        clashCustom,
		"surge_is_custom":        surgeCustom,
		"clash_placeholders":     []string{"{{PROXIES}}", "{{PROXY_NAMES}}"},
		"surge_placeholders":     []string{"{{MANAGED_CONFIG}}", "{{PROXY_LINES}}", "{{PROXY_NAMES}}"},
	})
}

func (s *Server) handleAdminPutTemplates(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ClashTemplate string `json:"clash_template"`
		SurgeTemplate string `json:"surge_template"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad request")
		return
	}
	if strings.TrimSpace(req.ClashTemplate) != "" {
		if err := validateClashTemplate(req.ClashTemplate); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if strings.TrimSpace(req.SurgeTemplate) != "" {
		if err := validateSurgeTemplate(req.SurgeTemplate); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if err := s.store.SetSetting("default_clash_template", req.ClashTemplate); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := s.store.SetSetting("default_surge_template", req.SurgeTemplate); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.store.AddAudit(adminFrom(r).Username, "templates.update", "default subscription templates updated")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleUserPutTemplate(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	var req struct {
		ClashTemplate string `json:"clash_template"`
		SurgeTemplate string `json:"surge_template"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad request")
		return
	}
	if strings.TrimSpace(req.ClashTemplate) != "" {
		if err := validateClashTemplate(req.ClashTemplate); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if strings.TrimSpace(req.SurgeTemplate) != "" {
		if err := validateSurgeTemplate(req.SurgeTemplate); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if err := s.store.UpdateUserTemplates(u.ID, req.ClashTemplate, req.SurgeTemplate); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	u.ClashTemplate = req.ClashTemplate
	u.SurgeTemplate = req.SurgeTemplate
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
