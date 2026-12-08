package httpapi

import (
	"bytes"
	"encoding/json"
	"image/png"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestConnectInfoAndQRCodeRequireAuthentication(t *testing.T) {
	api, _ := newTestServer(t, "")
	handler := api.Handler()

	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/connect-info", nil))
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated connect info status = %d, want %d", response.Code, http.StatusUnauthorized)
	}
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/connect-qr?ip=192.168.1.20", nil))
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated QR status = %d, want %d", response.Code, http.StatusUnauthorized)
	}

	login := httptest.NewRequest(http.MethodPost, "/api/login",
		strings.NewReader(`{"username":"admin","password":"test-password-123"}`))
	loginResponse := httptest.NewRecorder()
	handler.ServeHTTP(loginResponse, login)
	if loginResponse.Code != http.StatusOK {
		t.Fatalf("login status = %d, want %d", loginResponse.Code, http.StatusOK)
	}
	cookies := loginResponse.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("login did not return a session cookie")
	}

	qrRequest := httptest.NewRequest(http.MethodGet, "/api/connect-qr?ip=192.168.1.20", nil)
	qrRequest.AddCookie(cookies[0])
	qrResponse := httptest.NewRecorder()
	handler.ServeHTTP(qrResponse, qrRequest)
	if qrResponse.Code != http.StatusOK || qrResponse.Header().Get("Content-Type") != "image/png" {
		t.Fatalf("authenticated QR response status=%d content-type=%q", qrResponse.Code, qrResponse.Header().Get("Content-Type"))
	}
	qrImage, err := png.Decode(bytes.NewReader(qrResponse.Body.Bytes()))
	if err != nil {
		t.Fatalf("decode QR PNG: %v", err)
	}
	if qrImage.Bounds().Dx() != 280 || qrImage.Bounds().Dy() != 280 {
		t.Fatalf("QR dimensions = %v, want 280x280", qrImage.Bounds())
	}

	infoRequest := httptest.NewRequest(http.MethodGet, "/api/connect-info", nil)
	infoRequest.AddCookie(cookies[0])
	infoResponse := httptest.NewRecorder()
	handler.ServeHTTP(infoResponse, infoRequest)
	if infoResponse.Code != http.StatusOK {
		t.Fatalf("authenticated connect info status = %d, want %d", infoResponse.Code, http.StatusOK)
	}
	var result struct {
		Addresses []connectAddress `json:"addresses"`
	}
	if err := json.Unmarshal(infoResponse.Body.Bytes(), &result); err != nil {
		t.Fatalf("decode connect info: %v", err)
	}
	for _, address := range result.Addresses {
		if !strings.HasPrefix(address.URL, "https://") {
			t.Fatalf("LAN connection URL is not HTTPS: %q", address.URL)
		}
	}

	invalidQRRequest := httptest.NewRequest(http.MethodGet, "/api/connect-qr?ip=8.8.8.8", nil)
	invalidQRRequest.AddCookie(cookies[0])
	invalidQRResponse := httptest.NewRecorder()
	handler.ServeHTTP(invalidQRResponse, invalidQRRequest)
	if invalidQRResponse.Code != http.StatusBadRequest {
		t.Fatalf("public IP QR status = %d, want %d", invalidQRResponse.Code, http.StatusBadRequest)
	}
}
