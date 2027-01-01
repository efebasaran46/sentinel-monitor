package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestNormalizeBaseURL(t *testing.T) {
	got, err := normalizeBaseURL("")
	if err != nil || got != defaultBaseURL {
		t.Fatalf("normalizeBaseURL(empty) = %q, %v", got, err)
	}
	got, err = normalizeBaseURL("  https://localhost:9443/  ")
	if err != nil || got != "https://localhost:9443" {
		t.Fatalf("normalizeBaseURL(trim) = %q, %v", got, err)
	}
	for _, raw := range []string{"localhost:8080", "ftp://localhost:8080", "https://", ":::"} {
		if _, err := normalizeBaseURL(raw); err == nil {
			t.Fatalf("normalizeBaseURL(%q) expected error", raw)
		}
	}
}

func TestProxyForRequestBypassesLoopback(t *testing.T) {
	for _, target := range []string{
		"http://localhost:8080/healthz",
		"http://127.0.0.1:8081/healthz",
		"http://[::1]:8081/healthz",
	} {
		request := httptest.NewRequest(http.MethodGet, target, nil)
		proxy, err := proxyForRequest(request)
		if err != nil || proxy != nil {
			t.Fatalf("proxyForRequest(%s) = %v, %v; want nil proxy", target, proxy, err)
		}
	}
}

func TestAPIClientStoresSessionCookie(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/login":
			http.SetCookie(w, &http.Cookie{Name: "monitor_session", Value: "test-session", Path: "/", HttpOnly: true})
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"authenticated"}`))
		case "/api/history":
			cookie, err := r.Cookie("monitor_session")
			if err != nil || cookie.Value != "test-session" {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":"authentication required"}`))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"alerts":[]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	client, err := newAPIClient(server.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := client.Login(ctx, "admin", "test-password-123"); err != nil {
		t.Fatalf("Login error: %v", err)
	}
	if _, err := client.History(ctx, 10); err != nil {
		t.Fatalf("History after Login error: %v", err)
	}
}

func TestProbeMonitorChecksHealthStatus(t *testing.T) {
	healthy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" {
			t.Errorf("probe path = %q, want /healthz", r.URL.Path)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer healthy.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if !probeMonitor(ctx, healthy.URL, nil) {
		t.Fatal("probeMonitor expected healthy server")
	}

	unhealthy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	url := unhealthy.URL
	unhealthy.Close()
	if probeMonitor(ctx, url, nil) {
		t.Fatal("probeMonitor expected unavailable server to fail")
	}

	notReady := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer notReady.Close()
	if probeMonitor(ctx, notReady.URL, nil) {
		t.Fatal("probeMonitor should require HTTP 200")
	}
}
