package httpapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHubSubscriberReceivesBroadcastAndLatestWhenFull(t *testing.T) {
	h := newHub(nil)
	channel, unsubscribe := h.subscribe(2)
	defer unsubscribe()

	h.broadcast([]byte("first"))
	h.broadcast([]byte("second"))
	h.broadcast([]byte("third"))

	if got := string(<-channel); got != "second" {
		t.Fatalf("first delivered payload = %q, want second", got)
	}
	if got := string(<-channel); got != "third" {
		t.Fatalf("second delivered payload = %q, want third", got)
	}

	unsubscribe()
	unsubscribe()
	if _, ok := <-channel; ok {
		t.Fatal("subscriber channel remained open after unsubscribe")
	}
	h.broadcast([]byte("ignored"))
}

func TestHubCloseClosesSubscribers(t *testing.T) {
	h := newHub(nil)
	channel, unsubscribe := h.subscribe(4)
	defer unsubscribe()

	h.close()
	if _, ok := <-channel; ok {
		t.Fatal("subscriber channel remained open after hub close")
	}
	lateChannel, lateUnsubscribe := h.subscribe(4)
	defer lateUnsubscribe()
	if _, ok := <-lateChannel; ok {
		t.Fatal("subscriber created after close should be closed")
	}
}

func TestRuntimeHandlerExposesAPIsWithoutDashboard(t *testing.T) {
	api, _ := newTestServer(t, "")
	handler := api.RuntimeHandler()

	rootRequest := httptest.NewRequest(http.MethodGet, "/", nil)
	rootResponse := httptest.NewRecorder()
	handler.ServeHTTP(rootResponse, rootRequest)
	if rootResponse.Code != http.StatusNotFound {
		t.Fatalf("runtime root status = %d, want %d", rootResponse.Code, http.StatusNotFound)
	}
	if strings.Contains(rootResponse.Body.String(), "loginForm") {
		t.Fatal("runtime handler served dashboard markup")
	}

	for _, path := range []string{"/api/events", "/api/security-events"} {
		request := httptest.NewRequest(http.MethodGet, path, nil)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusUnauthorized {
			t.Fatalf("%s status = %d, want %d", path, response.Code, http.StatusUnauthorized)
		}
	}

	healthRequest := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	healthResponse := httptest.NewRecorder()
	handler.ServeHTTP(healthResponse, healthRequest)
	if healthResponse.Code != http.StatusOK {
		t.Fatalf("runtime health status = %d, want %d", healthResponse.Code, http.StatusOK)
	}
}
