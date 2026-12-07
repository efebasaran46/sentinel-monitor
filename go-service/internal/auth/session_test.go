package auth

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestSessionLifecycle(t *testing.T) {
	now := time.Now()
	manager := NewManager("admin", "test-password", time.Hour)

	if _, _, ok, err := manager.Login("admin", "wrong", now); err != nil || ok {
		t.Fatal("invalid credentials were accepted")
	}
	token, expiresAt, ok, err := manager.Login("admin", "test-password", now)
	if err != nil {
		t.Fatal(err)
	}
	if !ok || token == "" {
		t.Fatal("valid credentials were rejected")
	}
	if !manager.Valid(token, now.Add(time.Minute)) {
		t.Fatal("session should be valid before expiry")
	}
	if manager.Valid(token, expiresAt) {
		t.Fatal("session should expire at the expiry time")
	}
	manager.Logout(token)
	if manager.Valid(token, now) {
		t.Fatal("logged-out session should be invalid")
	}
}

func TestCookieFlags(t *testing.T) {
	manager := NewManager("admin", "test-password", time.Hour)
	recorder := httptest.NewRecorder()
	manager.SetCookie(recorder, "token", time.Now().Add(time.Hour), true)
	cookies := recorder.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("got %d cookies, want 1", len(cookies))
	}
	if !cookies[0].HttpOnly || !cookies[0].Secure ||
		cookies[0].SameSite != http.SameSiteStrictMode {
		t.Fatalf("cookie security flags are incomplete: %+v", cookies[0])
	}
}
