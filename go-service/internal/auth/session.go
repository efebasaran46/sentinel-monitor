package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"net/http"
	"sync"
	"time"
)

const CookieName = "monitor_session"

type session struct {
	expiresAt time.Time
}

type Manager struct {
	usernameHash [32]byte
	passwordHash [32]byte
	ttl          time.Duration
	mu           sync.Mutex
	sessions     map[string]session
}

func NewManager(username, password string, ttl time.Duration) *Manager {
	return &Manager{
		usernameHash: sha256.Sum256([]byte(username)),
		passwordHash: sha256.Sum256([]byte(password)),
		ttl:          ttl,
		sessions:     make(map[string]session),
	}
}

func (m *Manager) Login(username, password string, now time.Time) (string, time.Time, bool, error) {
	usernameHash := sha256.Sum256([]byte(username))
	passwordHash := sha256.Sum256([]byte(password))
	usernameOK := subtle.ConstantTimeCompare(usernameHash[:], m.usernameHash[:])
	passwordOK := subtle.ConstantTimeCompare(passwordHash[:], m.passwordHash[:])
	if usernameOK&passwordOK != 1 {
		return "", time.Time{}, false, nil
	}

	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		return "", time.Time{}, false, fmt.Errorf("generate session token: %w", err)
	}
	token := base64.RawURLEncoding.EncodeToString(tokenBytes)
	expiresAt := now.Add(m.ttl)

	m.mu.Lock()
	m.removeExpiredLocked(now)
	m.sessions[token] = session{expiresAt: expiresAt}
	m.mu.Unlock()
	return token, expiresAt, true, nil
}

func (m *Manager) Valid(token string, now time.Time) bool {
	if token == "" {
		return false
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	m.removeExpiredLocked(now)
	current, ok := m.sessions[token]
	if !ok {
		return false
	}
	if !now.Before(current.expiresAt) {
		delete(m.sessions, token)
		return false
	}
	return true
}

func (m *Manager) Logout(token string) {
	m.mu.Lock()
	delete(m.sessions, token)
	m.mu.Unlock()
}

func (m *Manager) TokenFromRequest(r *http.Request) string {
	cookie, err := r.Cookie(CookieName)
	if err != nil {
		return ""
	}
	return cookie.Value
}

func (m *Manager) SetCookie(w http.ResponseWriter, token string, expiresAt time.Time, secure bool) {
	http.SetCookie(w, &http.Cookie{
		Name:     CookieName,
		Value:    token,
		Path:     "/",
		Expires:  expiresAt,
		MaxAge:   int(m.ttl.Seconds()),
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteStrictMode,
	})
}

func (m *Manager) ClearCookie(w http.ResponseWriter, secure bool) {
	http.SetCookie(w, &http.Cookie{
		Name:     CookieName,
		Value:    "",
		Path:     "/",
		Expires:  time.Unix(1, 0),
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteStrictMode,
	})
}

func (m *Manager) removeExpiredLocked(now time.Time) {
	for token, current := range m.sessions {
		if !now.Before(current.expiresAt) {
			delete(m.sessions, token)
		}
	}
}
