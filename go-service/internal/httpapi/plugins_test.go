package httpapi

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"supheli-aktivite-araci/go-service/internal/store"
)

const samplePluginRegistration = `{
  "id": "sample-drive",
  "name": "Drive Health",
  "version": "1.0.0",
  "control_url": "http://127.0.0.1:9101",
  "ui": {
    "tab_title": {"en": "Drive Health", "tr": "Disk Sağlığı"},
    "icon": "◈",
    "cards": [
      {"id": "free_gb", "label": {"en": "Free Space", "tr": "Boş Alan"}, "unit": "GB", "icon": "▤"}
    ],
    "table": {
      "title": "Volumes",
      "searchable": true,
      "columns": [
        {"key": "volume", "label": {"en": "Volume", "tr": "Birim"}},
        {"key": "free_gb", "label": {"en": "Free (GB)", "tr": "Boş (GB)"}}
      ],
      "filters": ["volume"]
    },
    "actions": [
      {"id": "refresh", "label": {"en": "Refresh", "tr": "Yenile"}, "style": "secondary"},
      {"id": "run_scan", "label": "Run scan", "style": "primary", "confirm": {"en": "Run a scan?", "tr": "Tarama çalıştırılsın mı?"}}
    ]
  }
}`

func pluginTestRequest(method, path, body string) *http.Request {
	request := httptest.NewRequest(method, path, strings.NewReader(body))
	request.RemoteAddr = "127.0.0.1:50000"
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-Sentinel-Token", testAgentToken)
	return request
}

func TestPluginEndpointsRequireLoopbackAndToken(t *testing.T) {
	api, _ := newTestServer(t, "")
	api.agentToken = testAgentToken
	handler := api.Handler()

	remote := httptest.NewRequest(http.MethodPost, "/api/plugins/register", strings.NewReader(samplePluginRegistration))
	remote.RemoteAddr = "192.0.2.10:4321"
	remote.Header.Set("X-Sentinel-Token", testAgentToken)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, remote)
	if response.Code != http.StatusForbidden {
		t.Fatalf("non-loopback plugin registration status = %d, want %d", response.Code, http.StatusForbidden)
	}

	missingToken := httptest.NewRequest(http.MethodPost, "/api/plugins/register", strings.NewReader(samplePluginRegistration))
	missingToken.RemoteAddr = "127.0.0.1:50000"
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, missingToken)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("missing plugin token status = %d, want %d", response.Code, http.StatusUnauthorized)
	}

	badToken := pluginTestRequest(http.MethodPost, "/api/plugins/register", samplePluginRegistration)
	badToken.Header.Set("X-Sentinel-Token", strings.Repeat("f", 64))
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, badToken)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("invalid plugin token status = %d, want %d", response.Code, http.StatusUnauthorized)
	}

	nonLoopbackControl := strings.Replace(samplePluginRegistration, "http://127.0.0.1:9101", "http://192.0.2.5:9101", 1)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, pluginTestRequest(http.MethodPost, "/api/plugins/register", nonLoopbackControl))
	if response.Code != http.StatusBadRequest {
		t.Fatalf("non-loopback control_url status = %d, want %d: %s",
			response.Code, http.StatusBadRequest, response.Body.String())
	}
}

func TestPluginRegistrationDataAndOfflineLifecycle(t *testing.T) {
	api, _ := newTestServer(t, "")
	api.agentToken = testAgentToken
	clock := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	api.plugins.now = func() time.Time { return clock }

	response := httptest.NewRecorder()
	api.AgentHandler().ServeHTTP(response, pluginTestRequest(http.MethodPost, "/api/plugins/register", samplePluginRegistration))
	if response.Code != http.StatusCreated {
		t.Fatalf("register status = %d, body = %s", response.Code, response.Body.String())
	}
	var registered struct {
		Plugin struct {
			Status string `json:"status"`
			UI     struct {
				TabTitle struct {
					En string `json:"en"`
					Tr string `json:"tr"`
				} `json:"tab_title"`
			} `json:"ui"`
		} `json:"plugin"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &registered); err != nil {
		t.Fatal(err)
	}
	if registered.Plugin.Status != "online" || registered.Plugin.UI.TabTitle.En != "Drive Health" ||
		registered.Plugin.UI.TabTitle.Tr != "Disk Sağlığı" {
		t.Fatalf("unexpected registered plugin state: %+v", registered.Plugin)
	}

	data := `{"plugin_id":"sample-drive","timestamp":"2026-12-30T10:00:01Z","cards":{"free_gb":128.5},"rows":[{"volume":"C:","free_gb":128.5}]}`
	response = httptest.NewRecorder()
	api.AgentHandler().ServeHTTP(response, pluginTestRequest(http.MethodPost, "/api/plugins/data", data))
	if response.Code != http.StatusAccepted {
		t.Fatalf("data status = %d, body = %s", response.Code, response.Body.String())
	}

	unknownCard := `{"plugin_id":"sample-drive","timestamp":"2026-12-30T10:00:02Z","cards":{"missing":1}}`
	response = httptest.NewRecorder()
	api.AgentHandler().ServeHTTP(response, pluginTestRequest(http.MethodPost, "/api/plugins/data", unknownCard))
	if response.Code != http.StatusBadRequest {
		t.Fatalf("undeclared card data status = %d, want %d", response.Code, http.StatusBadRequest)
	}

	clock = clock.Add(31 * time.Second)
	offline := api.plugins.sweepOffline()
	if len(offline) != 1 || offline[0].Status != "offline" {
		t.Fatalf("sweepOffline() = %+v, want one offline plugin", offline)
	}

	response = httptest.NewRecorder()
	api.AgentHandler().ServeHTTP(response, pluginTestRequest(http.MethodPost, "/api/plugins/heartbeat", `{"plugin_id":"sample-drive"}`))
	if response.Code != http.StatusOK {
		t.Fatalf("heartbeat status = %d, body = %s", response.Code, response.Body.String())
	}

	uiRequest := httptest.NewRequest(http.MethodGet, "/api/ui/plugins", nil)
	unauthorized := httptest.NewRecorder()
	api.Handler().ServeHTTP(unauthorized, uiRequest)
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated plugin list status = %d, want %d", unauthorized.Code, http.StatusUnauthorized)
	}

	uiRequest = httptest.NewRequest(http.MethodGet, "/api/ui/plugins", nil)
	uiRequest.AddCookie(loginCookie(t, api.Handler()))
	uiResponse := httptest.NewRecorder()
	api.Handler().ServeHTTP(uiResponse, uiRequest)
	if uiResponse.Code != http.StatusOK {
		t.Fatalf("plugin list status = %d, body = %s", uiResponse.Code, uiResponse.Body.String())
	}
	var list struct {
		Plugins []struct {
			ID     string         `json:"id"`
			Status string         `json:"status"`
			Cards  map[string]any `json:"cards"`
			Rows   []map[string]any
		} `json:"plugins"`
	}
	if err := json.Unmarshal(uiResponse.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Plugins) != 1 || list.Plugins[0].ID != "sample-drive" || list.Plugins[0].Status != "online" {
		t.Fatalf("unexpected plugin list: %+v", list.Plugins)
	}
	if list.Plugins[0].Cards["free_gb"] != 128.5 || len(list.Plugins[0].Rows) != 1 {
		t.Fatalf("unexpected plugin data in list: %+v", list.Plugins[0])
	}
}

func TestPluginDataRequiresRegisteredPluginAndTable(t *testing.T) {
	api, _ := newTestServer(t, "")
	api.agentToken = testAgentToken

	response := httptest.NewRecorder()
	api.AgentHandler().ServeHTTP(response, pluginTestRequest(http.MethodPost, "/api/plugins/data",
		`{"plugin_id":"sample-drive","timestamp":"2026-12-30T10:00:01Z","cards":{}}`))
	if response.Code != http.StatusNotFound {
		t.Fatalf("data for unknown plugin status = %d, want %d", response.Code, http.StatusNotFound)
	}

	noTable := strings.Replace(samplePluginRegistration, `"table":`, `"table_disabled":`, 1)
	response = httptest.NewRecorder()
	api.AgentHandler().ServeHTTP(response, pluginTestRequest(http.MethodPost, "/api/plugins/register", noTable))
	if response.Code != http.StatusBadRequest {
		t.Fatalf("registration with unknown UI field status = %d, want %d", response.Code, http.StatusBadRequest)
	}
}

func TestPluginAlertIsPersistedAndQueued(t *testing.T) {
	api, database := newTestServer(t, "")
	api.agentToken = testAgentToken
	response := httptest.NewRecorder()
	api.AgentHandler().ServeHTTP(response, pluginTestRequest(http.MethodPost, "/api/plugins/register", samplePluginRegistration))
	if response.Code != http.StatusCreated {
		t.Fatalf("register status = %d", response.Code)
	}

	alert := `{"plugin_id":"sample-drive","severity":"high","title":"Low disk space","description":"C: volume is almost full","target":"C:","metadata":{"free_gb":"4.2"}}`
	response = httptest.NewRecorder()
	api.AgentHandler().ServeHTTP(response, pluginTestRequest(http.MethodPost, "/api/plugins/alert", alert))
	if response.Code != http.StatusAccepted {
		t.Fatalf("plugin alert status = %d, body = %s", response.Code, response.Body.String())
	}
	select {
	case queued := <-api.alertQueue:
		if queued.Rule != "PLUGIN:sample-drive" || queued.Title != "Low disk space" ||
			!strings.Contains(queued.Message, "target: C:") || !strings.Contains(queued.Message, "free_gb=4.2") {
			t.Fatalf("unexpected queued plugin alert: %+v", queued)
		}
	case <-time.After(time.Second):
		t.Fatal("plugin alert was not queued for the agent")
	}
	history, err := database.History(context.Background(), store.HistoryFilter{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(history.Alerts) != 1 || history.Alerts[0].Rule != "PLUGIN:sample-drive" ||
		history.Alerts[0].AppName != "Drive Health" || history.Alerts[0].Severity != "high" {
		t.Fatalf("plugin alert was not persisted: %+v", history.Alerts)
	}
}

func TestPluginActionIsProxiedToControlURL(t *testing.T) {
	received := make(chan struct {
		path   string
		token  string
		action string
	}, 1)
	plugin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var request struct {
			ActionID string `json:"action_id"`
		}
		_ = json.Unmarshal(body, &request)
		received <- struct {
			path   string
			token  string
			action string
		}{path: r.URL.Path, token: r.Header.Get("X-Sentinel-Token"), action: request.ActionID}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok","message":"scan started"}`))
	}))
	defer plugin.Close()

	registration := strings.Replace(samplePluginRegistration, "http://127.0.0.1:9101", plugin.URL, 1)
	api, _ := newTestServer(t, "")
	api.agentToken = testAgentToken
	response := httptest.NewRecorder()
	api.AgentHandler().ServeHTTP(response, pluginTestRequest(http.MethodPost, "/api/plugins/register", registration))
	if response.Code != http.StatusCreated {
		t.Fatalf("register status = %d, body = %s", response.Code, response.Body.String())
	}

	actionRequest := httptest.NewRequest(http.MethodPost, "/api/ui/plugins/sample-drive/action/run_scan", nil)
	response = httptest.NewRecorder()
	api.Handler().ServeHTTP(response, actionRequest)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated action status = %d, want %d", response.Code, http.StatusUnauthorized)
	}

	actionRequest = httptest.NewRequest(http.MethodPost, "/api/ui/plugins/sample-drive/action/run_scan", nil)
	actionRequest.AddCookie(loginCookie(t, api.Handler()))
	response = httptest.NewRecorder()
	api.Handler().ServeHTTP(response, actionRequest)
	if response.Code != http.StatusOK {
		t.Fatalf("action status = %d, body = %s", response.Code, response.Body.String())
	}
	if !strings.Contains(response.Body.String(), `"scan started"`) {
		t.Fatalf("action response does not contain plugin result: %s", response.Body.String())
	}
	select {
	case call := <-received:
		if call.path != "/action/run_scan" || call.token != testAgentToken || call.action != "run_scan" {
			t.Fatalf("unexpected plugin action request: %+v", call)
		}
	case <-time.After(time.Second):
		t.Fatal("plugin action was not forwarded")
	}

	unknownRequest := httptest.NewRequest(http.MethodPost, "/api/ui/plugins/sample-drive/action/missing", nil)
	unknownRequest.AddCookie(loginCookie(t, api.Handler()))
	response = httptest.NewRecorder()
	api.Handler().ServeHTTP(response, unknownRequest)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("unknown action status = %d, want %d", response.Code, http.StatusBadRequest)
	}
}
