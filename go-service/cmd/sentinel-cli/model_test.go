package main

import (
	"strings"
	"testing"
	"time"

	"supheli-aktivite-araci/go-service/internal/contract"
)

func newTestModel() *model {
	m := newModel("admin")
	m.now = time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	m.connected = true
	m.capabilities = capabilities{
		ProcessTermination: true,
		ProcessControl:     true,
		SecurityEvents:     true,
		Whitelist:          true,
		Plugins:            true,
	}
	return m
}

func testMetric(pid uint32, app string) contract.ProcessMetrics {
	return contract.ProcessMetrics{
		Timestamp: "2026-01-01T12:00:00Z",
		PID:       pid,
		AppName:   app,
	}
}

func TestPendingApprovalsIgnoreResolvedEvents(t *testing.T) {
	m := newTestModel()
	base := m.now.Add(-time.Minute)
	m.ApplyRefresh(refreshData{
		events: []eventRecord{
			{ID: 1, EventType: contract.EventTypeZeroTrustExecution, ApprovalID: "a1", PID: 100, ProcessName: "one.exe", Title: "Pending one", OccurredAt: base},
			{ID: 2, EventType: contract.EventTypeZeroTrustExecution, ApprovalID: "a2", PID: 200, ProcessName: "two.exe", Title: "Pending two", OccurredAt: base.Add(time.Second)},
			{ID: 3, EventType: contract.EventTypeZeroTrustDecision, ApprovalID: "a1", PID: 100, ProcessName: "one.exe", OccurredAt: base.Add(2 * time.Second)},
		},
	})
	pending := m.pendingApprovals()
	if len(pending) != 1 || pending[0].ApprovalID != "a2" {
		t.Fatalf("pending approvals = %+v, want only a2", pending)
	}

	m.HandleWSEvent(wsEvent{
		kind: wsSecurityEvent,
		event: eventRecord{
			ID:          4,
			EventType:   contract.EventTypeZeroTrustDecision,
			ApprovalID:  "a2",
			OccurredAt:  m.now,
			ProcessName: "two.exe",
		},
	})
	if pending := m.pendingApprovals(); len(pending) != 0 {
		t.Fatalf("live decision did not clear pending approval: %+v", pending)
	}
}

func TestProcessMetricsTickPrunesStaleEntries(t *testing.T) {
	m := newTestModel()
	m.HandleWSEvent(wsEvent{kind: wsMetric, metric: testMetric(100, "first.exe")})
	m.HandleWSEvent(wsEvent{kind: wsMetric, metric: testMetric(200, "second.exe")})
	if len(m.metrics) != 2 {
		t.Fatalf("metrics count = %d, want 2", len(m.metrics))
	}
	m.Tick(m.now.Add(3 * time.Second))
	if len(m.metrics) != 2 {
		t.Fatalf("metrics pruned too early: %d", len(m.metrics))
	}
	m.Tick(m.now.Add(5 * time.Second))
	if len(m.metrics) != 0 {
		t.Fatalf("stale metrics were not pruned: %+v", m.metrics)
	}
	if m.selectedPID != 0 {
		t.Fatalf("selected PID = %d, want 0", m.selectedPID)
	}
}

func TestProcessRemovedClearsSelection(t *testing.T) {
	m := newTestModel()
	m.HandleWSEvent(wsEvent{kind: wsMetric, metric: testMetric(100, "first.exe")})
	m.HandleWSEvent(wsEvent{kind: wsMetric, metric: testMetric(200, "second.exe")})
	m.selectedPID = 200
	m.HandleWSEvent(wsEvent{kind: wsProcessRemoved, pid: 200})
	if _, ok := m.metrics[200]; ok {
		t.Fatal("removed process remains in metrics")
	}
	if m.selectedPID == 200 {
		t.Fatal("removed process remains selected")
	}
}

func TestProcessActionsProduceControlCommands(t *testing.T) {
	m := newTestModel()
	m.HandleWSEvent(wsEvent{kind: wsMetric, metric: testMetric(100, "app.exe")})

	tests := []struct {
		key    rune
		action string
	}{
		{key: 'k', action: contract.CommandTerminate},
		{key: 's', action: contract.CommandSuspend},
		{key: 'u', action: contract.CommandResume},
		{key: 'x', action: contract.CommandQuarantine},
	}
	for _, test := range tests {
		quit, command := m.HandleKey(keyEvent{kind: keyRune, ch: test.key})
		if quit || command == nil {
			t.Fatalf("key %q returned quit=%v command=%v", test.key, quit, command)
		}
		if command.kind != cmdControl || command.control.Action != test.action ||
			command.control.PID != 100 || command.control.AppName != "app.exe" {
			t.Fatalf("key %q command = %+v", test.key, command.control)
		}
		if !m.inflight[command.key] {
			t.Fatalf("key %q did not mark command %q in flight", test.key, command.key)
		}
		m.HandleCommandResult(*command, nil, pluginActionResponse{})
		if m.inflight[command.key] {
			t.Fatalf("key %q did not clear in flight state", test.key)
		}
	}
}

func TestProcessActionsRequireCapability(t *testing.T) {
	m := newTestModel()
	m.capabilities.ProcessControl = false
	m.HandleWSEvent(wsEvent{kind: wsMetric, metric: testMetric(100, "app.exe")})
	_, command := m.HandleKey(keyEvent{kind: keyRune, ch: 'k'})
	if command != nil {
		t.Fatalf("action should be blocked without capability: %+v", command)
	}
	if !strings.Contains(m.toast, "unavailable") {
		t.Fatalf("expected unavailable toast, got %q", m.toast)
	}
}

func TestDefenseActionsResolveApproval(t *testing.T) {
	tests := []struct {
		key        rune
		wantAction string
	}{
		{key: 'a', wantAction: contract.CommandAllowExecution},
		{key: 'd', wantAction: contract.CommandDenyExecution},
		{key: 'w', wantAction: actionWhitelist},
		{key: 'k', wantAction: contract.CommandTerminate},
	}
	for _, test := range tests {
		m := newTestModel()
		m.ApplyRefresh(refreshData{
			events: []eventRecord{{
				ID:          1,
				EventType:   contract.EventTypeZeroTrustExecution,
				ApprovalID:  "approval-1",
				PID:         321,
				ProcessName: "pending.exe",
				Title:       "Pending execution",
				Severity:    "high",
				OccurredAt:  m.now,
			}},
			capabilities: m.capabilities,
		})
		m.switchTab(tabDefense)
		_, command := m.HandleKey(keyEvent{kind: keyRune, ch: test.key})
		if command == nil {
			t.Fatalf("key %q returned no command", test.key)
		}
		if command.kind != cmdControl || command.control.Action != test.wantAction ||
			command.control.ApprovalID != "approval-1" || command.control.PID != 321 ||
			command.control.AppName != "pending.exe" {
			t.Fatalf("key %q control = %+v", test.key, command.control)
		}
		whitelistBefore := m.whitelistCount
		m.HandleCommandResult(*command, nil, pluginActionResponse{})
		if pending := m.pendingApprovals(); len(pending) != 0 {
			t.Fatalf("key %q left pending approvals: %+v", test.key, pending)
		}
		if test.wantAction == actionWhitelist && m.whitelistCount != whitelistBefore+1 {
			t.Fatalf("whitelist count = %d, want %d", m.whitelistCount, whitelistBefore+1)
		}
	}
}

func testPlugin() contract.PluginState {
	return contract.PluginState{
		ID:       "drive-health",
		Name:     "Drive Health",
		Version:  "1.0.0",
		Status:   contract.PluginStatusOnline,
		LastSeen: time.Date(2026, 1, 1, 11, 59, 55, 0, time.UTC),
		Cards:    map[string]any{"health": 92},
		Rows: []map[string]any{
			{"name": "C:", "status": "healthy"},
			{"name": "D:", "status": "warning"},
		},
		UI: contract.PluginUI{
			TabTitle: contract.LocalizedText{En: "Drive Health", Tr: "Disk Sagligi"},
			Cards: []contract.PluginCard{{
				ID:    "health",
				Label: contract.LocalizedText{En: "Health", Tr: "Saglik"},
				Unit:  "%",
			}},
			Table: &contract.PluginTable{
				Title: &contract.LocalizedText{En: "Volumes", Tr: "Birimler"},
				Columns: []contract.PluginTableColumn{
					{Key: "name", Label: contract.LocalizedText{En: "Volume", Tr: "Birim"}},
					{Key: "status", Label: contract.LocalizedText{En: "Status", Tr: "Durum"}},
				},
			},
			Actions: []contract.PluginAction{
				{ID: "run_scan", Label: contract.LocalizedText{En: "Run scan", Tr: "Taramayi baslat"}},
				{ID: "clear_log", Label: contract.LocalizedText{En: "Clear log", Tr: "Gunlugu temizle"}, Confirm: &contract.LocalizedText{En: "Clear the plugin log?", Tr: "Gunluk temizlensin mi?"}},
			},
		},
	}
}

func TestPluginActionRequiresConfirmation(t *testing.T) {
	m := newTestModel()
	m.ApplyRefresh(refreshData{plugins: []contract.PluginState{testPlugin()}})
	m.switchTab(tabPlugins)

	_, command := m.HandleKey(keyEvent{kind: keyRune, ch: ']'})
	if command != nil || m.pluginActionIndex != 1 {
		t.Fatalf("cycle action = %v index=%d, want index 1", command, m.pluginActionIndex)
	}
	_, command = m.HandleKey(keyEvent{kind: keyEnter})
	if command != nil {
		t.Fatalf("confirmed action fired on first Enter: %+v", command)
	}
	if !strings.Contains(m.toast, "Press Enter again") {
		t.Fatalf("expected confirmation toast, got %q", m.toast)
	}
	_, command = m.HandleKey(keyEvent{kind: keyEnter})
	if command == nil || command.kind != cmdPlugin || command.pluginID != "drive-health" || command.actionID != "clear_log" {
		t.Fatalf("second Enter command = %+v", command)
	}
	if !m.inflight[command.key] {
		t.Fatalf("plugin action not marked in flight")
	}
	response := pluginActionResponse{Result: []byte(`{"message":"log cleared"}`)}
	m.HandleCommandResult(*command, nil, response)
	if m.inflight[command.key] {
		t.Fatalf("plugin action in flight state not cleared")
	}
	if !strings.Contains(m.toast, "log cleared") {
		t.Fatalf("expected plugin result message toast, got %q", m.toast)
	}
}

func TestPluginActionSkipsConfirmationWhenAbsent(t *testing.T) {
	m := newTestModel()
	m.ApplyRefresh(refreshData{plugins: []contract.PluginState{testPlugin()}})
	m.switchTab(tabPlugins)
	_, command := m.HandleKey(keyEvent{kind: keyEnter})
	if command == nil || command.actionID != "run_scan" {
		t.Fatalf("Enter without confirm = %+v, want run_scan", command)
	}
}

func TestOfflinePluginDoesNotDispatch(t *testing.T) {
	m := newTestModel()
	plugin := testPlugin()
	plugin.Status = contract.PluginStatusOffline
	m.ApplyRefresh(refreshData{plugins: []contract.PluginState{plugin}})
	m.switchTab(tabPlugins)
	_, command := m.HandleKey(keyEvent{kind: keyEnter})
	if command != nil {
		t.Fatalf("offline plugin dispatched action: %+v", command)
	}
	if !strings.Contains(m.toast, "offline") {
		t.Fatalf("expected offline toast, got %q", m.toast)
	}
}

func TestPluginTableFiltering(t *testing.T) {
	m := newTestModel()
	plugin := testPlugin()
	m.ApplyRefresh(refreshData{plugins: []contract.PluginState{plugin}})
	m.switchTab(tabPlugins)
	m.pluginQuery = "warning"
	rows := m.pluginVisibleRows(plugin, m.pluginQuery)
	if len(rows) != 1 || rows[0]["name"] != "D:" {
		t.Fatalf("filtered rows = %+v, want only D:", rows)
	}
	m.pluginQuery = ""
	rows = m.pluginVisibleRows(plugin, m.pluginQuery)
	if len(rows) != 2 {
		t.Fatalf("unfiltered rows = %d, want 2", len(rows))
	}
}

func TestAlertFilteringAndSelection(t *testing.T) {
	m := newTestModel()
	m.ApplyRefresh(refreshData{
		history: historyResponse{Alerts: []historyAlert{{
			CreatedAt: m.now.Add(-2 * time.Minute),
			PID:       10,
			AppName:   "alpha.exe",
			Severity:  "warning",
			Rule:      "R1",
			Title:     "Alpha alert",
		}}},
		events: []eventRecord{{
			ID:          2,
			EventType:   contract.EventTypeBlockedNetwork,
			OccurredAt:  m.now.Add(-time.Minute),
			PID:         20,
			ProcessName: "beta.exe",
			Severity:    "high",
			Title:       "Beta alert",
		}},
	})
	if items := m.alertItems(); len(items) != 2 || items[0].title != "Beta alert" {
		t.Fatalf("alerts not sorted or merged: %+v", items)
	}
	m.switchTab(tabAlerts)
	m.alertQuery = "alpha"
	m.ensureSelections()
	items := m.visibleAlertItems()
	if len(items) != 1 || items[0].appName != "alpha.exe" {
		t.Fatalf("filtered alerts = %+v", items)
	}
	if m.selectedAlert != items[0].key {
		t.Fatalf("selected alert key = %q, want %q", m.selectedAlert, items[0].key)
	}
}

func TestSearchInput(t *testing.T) {
	m := newTestModel()
	m.HandleWSEvent(wsEvent{kind: wsMetric, metric: testMetric(100, "alpha.exe")})
	m.HandleWSEvent(wsEvent{kind: wsMetric, metric: testMetric(200, "beta.exe")})
	_, command := m.HandleKey(keyEvent{kind: keyRune, ch: '/'})
	if command != nil || !m.searchMode {
		t.Fatalf("slash did not enter search mode")
	}
	for _, ch := range "beta" {
		m.HandleKey(keyEvent{kind: keyRune, ch: ch})
	}
	if m.processQuery != "beta" {
		t.Fatalf("query = %q, want beta", m.processQuery)
	}
	rows := m.processRows()
	if len(rows) != 1 || rows[0].PID != 200 {
		t.Fatalf("filtered processes = %+v", rows)
	}
	m.HandleKey(keyEvent{kind: keyBackspace})
	if m.processQuery != "bet" {
		t.Fatalf("query after backspace = %q", m.processQuery)
	}
	m.HandleKey(keyEvent{kind: keyEnter})
	if m.searchMode {
		t.Fatal("Enter did not leave search mode")
	}
	m.HandleKey(keyEvent{kind: keyRune, ch: '/'})
	m.HandleKey(keyEvent{kind: keyEsc})
	if m.searchMode || m.processQuery != "" {
		t.Fatalf("Esc did not clear search: mode=%v query=%q", m.searchMode, m.processQuery)
	}
}

func TestTabAndQuitKeys(t *testing.T) {
	m := newTestModel()
	_, command := m.HandleKey(keyEvent{kind: keyRune, ch: '4'})
	if command != nil || m.tab != tabPlugins {
		t.Fatalf("tab = %d, want plugins", m.tab)
	}
	m.HandleKey(keyEvent{kind: keyTab})
	if m.tab != 0 {
		t.Fatalf("Tab did not wrap to first tab: %d", m.tab)
	}
	quit, command := m.HandleKey(keyEvent{kind: keyRune, ch: '?'})
	if quit || command != nil || !m.help {
		t.Fatalf("? help: quit=%v command=%v help=%v", quit, command, m.help)
	}
	m.HandleKey(keyEvent{kind: keyRune, ch: 'x'})
	if m.help {
		t.Fatal("help overlay did not close on key press")
	}
	quit, command = m.HandleKey(keyEvent{kind: keyRune, ch: 'q'})
	if !quit || command != nil {
		t.Fatalf("q quit = %v command=%v", quit, command)
	}
	quit, command = m.HandleKey(keyEvent{kind: keyRune, ch: 'Q'})
	if !quit || command != nil {
		t.Fatalf("Q quit = %v command=%v", quit, command)
	}
}

func TestRenderScreenDoesNotPanic(t *testing.T) {
	m := newTestModel()
	plugin := testPlugin()
	m.HandleWSEvent(wsEvent{kind: wsMetric, metric: testMetric(100, "app.exe")})
	m.ApplyRefresh(refreshData{
		history: historyResponse{Alerts: []historyAlert{{
			CreatedAt: m.now, PID: 100, AppName: "app.exe", Severity: "warning", Rule: "R1",
			Title: "Suspicious behavior", Message: "A long alert message that should wrap safely.",
		}}},
		events: []eventRecord{{
			ID: 1, EventType: contract.EventTypeZeroTrustExecution, ApprovalID: "a1", PID: 321,
			ProcessName: "pending.exe", Severity: "high", Title: "Pending execution",
			OccurredAt: m.now, Event: []byte(`{"process_path":"C:\\temp\\pending.exe","sha256":"abc","signature_status":"unsigned","reason":"untrusted path"}`),
		}},
		plugins:      []contract.PluginState{plugin},
		whitelist:    []whitelistEntry{{SHA256: "abc"}},
		capabilities: m.capabilities,
	})
	for _, width := range []int{60, 80, 120} {
		for _, height := range []int{16, 24, 40} {
			for tab := 0; tab < tabCount; tab++ {
				m.tab = tab
				for _, text := range []string{
					renderScreen(m, width, height),
				} {
					if text == "" {
						t.Fatalf("empty render at %dx%d tab %d", width, height, tab)
					}
				}
			}
		}
	}
	m.help = true
	if output := renderScreen(m, 80, 24); !strings.Contains(output, "Keyboard shortcuts") {
		t.Fatal("help output missing title")
	}
	m.help = false
	m.switchTab(tabProcesses)
	m.searchMode = true
	m.processQuery = "app"
	if output := renderScreen(m, 80, 24); !strings.Contains(output, "Filter") {
		t.Fatal("search prompt missing from render")
	}
}
