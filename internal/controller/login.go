package controller

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

const (
	loginFailureLimit  = 10
	loginFailureWindow = 10 * time.Minute
	loginLockout       = 10 * time.Minute
	loginMaxTracked    = 4096
)

type loginAttempt struct {
	fails        int
	windowStart  time.Time
	blockedUntil time.Time
}

// dummyPasswordHash is compared when a username does not exist so that login
// timing does not reveal account existence.
var dummyPasswordHash = func() []byte {
	h, err := bcrypt.GenerateFromPassword([]byte("alloy-dummy-password-not-used"), bcrypt.DefaultCost)
	if err != nil {
		return nil
	}
	return h
}()

func loginKey(kind, username string) string {
	return kind + "|" + strings.ToLower(strings.TrimSpace(username))
}

func (s *Server) loginBlocked(kind, username string) (bool, time.Duration) {
	key := loginKey(kind, username)
	now := time.Now()
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	a := s.loginFailures[key]
	if a == nil {
		return false, 0
	}
	if a.blockedUntil.After(now) {
		return true, a.blockedUntil.Sub(now)
	}
	if !a.windowStart.IsZero() && now.Sub(a.windowStart) > loginFailureWindow {
		delete(s.loginFailures, key)
	}
	return false, 0
}

func (s *Server) cleanupLoginFailuresLocked(now time.Time) {
	if len(s.loginFailures) < loginMaxTracked {
		return
	}
	for k, a := range s.loginFailures {
		if !a.blockedUntil.After(now) && (a.windowStart.IsZero() || now.Sub(a.windowStart) > loginFailureWindow) {
			delete(s.loginFailures, k)
		}
	}
	for len(s.loginFailures) >= loginMaxTracked {
		for k := range s.loginFailures {
			delete(s.loginFailures, k)
			break
		}
	}
}

func (s *Server) recordLoginFailure(kind, username string) {
	key := loginKey(kind, username)
	now := time.Now()
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	if s.loginFailures == nil {
		s.loginFailures = map[string]*loginAttempt{}
	}
	s.cleanupLoginFailuresLocked(now)
	a := s.loginFailures[key]
	if a == nil || (!a.windowStart.IsZero() && now.Sub(a.windowStart) > loginFailureWindow) {
		a = &loginAttempt{windowStart: now}
	}
	a.fails++
	if a.fails >= loginFailureLimit {
		a.blockedUntil = now.Add(loginLockout)
		a.fails = 0
		a.windowStart = now
	}
	s.loginFailures[key] = a
}

func (s *Server) clearLoginFailures(kind, username string) {
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	delete(s.loginFailures, loginKey(kind, username))
}

func checkPasswordOrDummy(hash, pw string) bool {
	h := dummyPasswordHash
	if len(h) == 0 {
		h = []byte("$2a$10$invalidinvalidinvalidinvalidinvalidinvalidinvalidinvalidinva")
	}
	if hash != "" {
		h = []byte(hash)
	}
	ok := bcrypt.CompareHashAndPassword(h, []byte(pw)) == nil
	return ok && hash != ""
}

func writeTooManyAttempts(w http.ResponseWriter, retry time.Duration) {
	secs := int(retry.Seconds())
	if secs < 1 {
		secs = 1
	}
	w.Header().Set("Retry-After", strconv.Itoa(secs))
	writeErr(w, http.StatusTooManyRequests, "登录失败次数过多，请稍后再试")
}
