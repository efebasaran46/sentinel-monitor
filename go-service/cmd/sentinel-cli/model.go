package main

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"supheli-aktivite-araci/go-service/internal/contract"
)

const (
	tabProcesses = iota
	tabAlerts
	tabDefense
	tabPlugins
	tabCount
)

const (
	actionWhitelist = "whitelist"

	processStaleAfter = 4 * time.Second
	toastDuration     = 4 * time.Second
	maxSecurityEvents = 500
)

type refreshData struct {
	history      historyResponse
	events       []eventRecord
	plugins      []contract.PluginState
	whitelist    []whitelistEntry
	capabilities capabilities
}

type commandKind int

const (
	cmdControl commandKind = iota
	cmdPlugin
	cmdRefresh
)

type uiCommand struct {
	kind           commandKind
	key            string
	control        controlRequest
	pluginID       string
	pluginName     string
	actionID       string
	actionLabel    string
	successMessage string
	failureLabel   string
}

type alertItem struct {
	key         string
	occurredAt  time.Time
	severity    string
	title       string
	message     string
	appName     string
	rule        string
	eventType   string
	pid         uint32
	historyItem bool
}

type model struct {
	username string
	mode     string
	now      time.Time

	tab         int
	connected   bool
	wsMessage   string
	lastUpdate  time.Time
	lastRefresh time.Time
	toast       string
	toastTone   string
	toastUntil  time.Time
	help        bool

	searchMode bool

	capabilities capabilities

	metrics      map[uint32]contract.ProcessMetrics
	metricSeen   map[uint32]time.Time
	selectedPID  uint32
	processQuery string

	historyAlerts  []historyAlert
	securityEvents []eventRecord
	selectedAlert  string
	alertQuery     string

	resolvedApprovals map[string]bool
	selectedApproval  string
	whitelistCount    int

	plugins           map[string]contract.PluginState
	selectedPluginID  string
	pluginActionIndex int
	pluginQuery       string
	pluginRowOffset   int
	confirmPluginKey  string

	inflight map[string]bool
}

func newModel(username string) *model {
	return &model{
		username:          username,
		mode:              "REMOTE",
		now:               time.Now(),
		metrics:           make(map[uint32]contract.ProcessMetrics),
		metricSeen:        make(map[uint32]time.Time),
		resolvedApprovals: make(map[string]bool),
		plugins:           make(map[string]contract.PluginState),
		inflight:          make(map[string]bool),
	}
}

func (m *model) setToast(text, tone string) {
	m.toast = text
	m.toastTone = tone
	m.toastUntil = m.now.Add(toastDuration)
}

func (m *model) clearToast() {
	m.toast = ""
	m.toastTone = ""
	m.toastUntil = time.Time{}
}

func (m *model) Tick(now time.Time) {
	m.now = now
	if m.toast != "" && !now.Before(m.toastUntil) {
		m.clearToast()
	}
	pruned := false
	for pid, seen := range m.metricSeen {
		if now.Sub(seen) > processStaleAfter {
			delete(m.metricSeen, pid)
			delete(m.metrics, pid)
			pruned = true
		}
	}
	if pruned {
		m.ensureSelections()
	}
}

func (m *model) ApplyRefresh(data refreshData) {
	m.historyAlerts = append([]historyAlert(nil), data.history.Alerts...)
	events := append([]eventRecord(nil), data.events...)
	sortSecurityEvents(events)
	if len(events) > maxSecurityEvents {
		events = events[:maxSecurityEvents]
	}
	m.securityEvents = events
	m.plugins = make(map[string]contract.PluginState, len(data.plugins))
	for _, plugin := range data.plugins {
		if plugin.ID != "" {
			m.plugins[plugin.ID] = plugin
		}
	}
	m.whitelistCount = len(data.whitelist)
	m.capabilities = data.capabilities
	m.lastRefresh = m.now
	m.ensureSelections()
}

func (m *model) HandleWSEvent(event wsEvent) {
	switch event.kind {
	case wsMetric:
		metric := event.metric
		m.metrics[metric.PID] = metric
		m.metricSeen[metric.PID] = m.now
		m.lastUpdate = m.now
	case wsSecurityEvent:
		m.upsertSecurityEvent(event.event)
		if event.event.EventType == contract.EventTypeZeroTrustDecision && event.event.ApprovalID != "" {
			m.resolvedApprovals[event.event.ApprovalID] = true
			m.lastUpdate = m.now
		} else {
			m.lastUpdate = m.now
			severity := normalizeSeverity(event.event.Severity)
			if severity == "high" || severity == "critical" || severity == "warning" {
				title := event.event.Title
				if title == "" {
					title = event.event.EventType
				}
				process := event.event.ProcessName
				if process != "" {
					title += " (" + process + ")"
				}
				tone := "warning"
				if severity == "critical" || severity == "high" {
					tone = "error"
				}
				m.setToast("Security event: "+title, tone)
			}
		}
	case wsPluginUpdate:
		if event.plugin.ID != "" {
			m.plugins[event.plugin.ID] = event.plugin
			m.lastUpdate = m.now
		}
	case wsPluginAlert:
		name := event.pluginName
		if name == "" {
			name = event.pluginID
		}
		title := event.title
		if title == "" {
			title = event.description
		}
		if title == "" {
			title = "new alert"
		}
		tone := "warning"
		switch normalizeSeverity(event.severity) {
		case "critical", "high":
			tone = "error"
		case "info", "low":
			tone = "info"
		}
		m.setToast("Plugin alert: "+name+" - "+title, tone)
		m.lastUpdate = m.now
	case wsProcessRemoved:
		delete(m.metrics, event.pid)
		delete(m.metricSeen, event.pid)
		if m.selectedPID == event.pid {
			m.selectedPID = 0
		}
	case wsApprovalResolved:
		if event.approvalID != "" {
			m.resolvedApprovals[event.approvalID] = true
		}
	}
	m.ensureSelections()
}

func sortSecurityEvents(events []eventRecord) {
	sort.SliceStable(events, func(i, j int) bool {
		left, right := events[i].time(), events[j].time()
		if !left.Equal(right) {
			return left.After(right)
		}
		return events[i].ID > events[j].ID
	})
}

func (m *model) upsertSecurityEvent(record eventRecord) {
	index := -1
	for i := range m.securityEvents {
		if record.ID != 0 && m.securityEvents[i].ID == record.ID {
			index = i
			break
		}
		if record.ID == 0 && m.securityEvents[i].EventType == record.EventType &&
			m.securityEvents[i].ApprovalID == record.ApprovalID &&
			m.securityEvents[i].OccurredAt.Equal(record.OccurredAt) &&
			m.securityEvents[i].PID == record.PID {
			index = i
			break
		}
	}
	if index >= 0 {
		m.securityEvents[index] = record
	} else {
		m.securityEvents = append(m.securityEvents, record)
	}
	sortSecurityEvents(m.securityEvents)
	if len(m.securityEvents) > maxSecurityEvents {
		m.securityEvents = m.securityEvents[:maxSecurityEvents]
	}
}

func (m *model) pendingApprovals() []eventRecord {
	decided := make(map[string]bool)
	for _, event := range m.securityEvents {
		if event.EventType == contract.EventTypeZeroTrustDecision && event.ApprovalID != "" {
			decided[event.ApprovalID] = true
		}
	}
	seen := make(map[string]bool)
	result := make([]eventRecord, 0)
	for _, event := range m.securityEvents {
		if event.EventType != contract.EventTypeZeroTrustExecution {
			continue
		}
		approvalID := strings.TrimSpace(event.ApprovalID)
		if approvalID == "" || decided[approvalID] || m.resolvedApprovals[approvalID] || seen[approvalID] {
			continue
		}
		seen[approvalID] = true
		result = append(result, event)
	}
	return result
}

func (m *model) processRows() []contract.ProcessMetrics {
	query := strings.ToLower(strings.TrimSpace(m.processQuery))
	rows := make([]contract.ProcessMetrics, 0, len(m.metrics))
	for _, metric := range m.metrics {
		if query != "" {
			haystack := strings.ToLower(metric.AppName) + " " + strconv.FormatUint(uint64(metric.PID), 10) + " " +
				strings.Join(metric.RemoteIPs, " ")
			if !strings.Contains(haystack, query) {
				continue
			}
		}
		rows = append(rows, metric)
	}
	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i].CPUPercent != rows[j].CPUPercent {
			return rows[i].CPUPercent > rows[j].CPUPercent
		}
		if rows[i].RAMMB != rows[j].RAMMB {
			return rows[i].RAMMB > rows[j].RAMMB
		}
		return rows[i].PID < rows[j].PID
	})
	return rows
}

func (m *model) selectedProcess() (contract.ProcessMetrics, bool) {
	process, ok := m.metrics[m.selectedPID]
	return process, ok
}

func (m *model) latestSystemMetric() (contract.ProcessMetrics, bool) {
	var latest contract.ProcessMetrics
	found := false
	var latestTime time.Time
	for _, metric := range m.metrics {
		parsed, err := time.Parse(time.RFC3339Nano, metric.Timestamp)
		if err != nil {
			parsed = time.Time{}
		}
		if !found || parsed.After(latestTime) {
			latest = metric
			latestTime = parsed
			found = true
		}
	}
	return latest, found
}

func (m *model) alertItems() []alertItem {
	items := make([]alertItem, 0, len(m.historyAlerts)+len(m.securityEvents))
	for _, alert := range m.historyAlerts {
		title := alert.Title
		if title == "" {
			title = alert.Rule
		}
		if title == "" {
			title = "Alert"
		}
		severity := alert.Severity
		if severity == "" {
			severity = "warning"
		}
		items = append(items, alertItem{
			key:         fmt.Sprintf("alert:%d:%s:%d:%s:%s", alert.CreatedAt.UnixNano(), alert.Rule, alert.PID, alert.AppName, alert.Title),
			occurredAt:  alert.CreatedAt,
			severity:    severity,
			title:       title,
			message:     alert.Message,
			appName:     alert.AppName,
			rule:        alert.Rule,
			pid:         alert.PID,
			historyItem: true,
		})
	}
	for _, event := range m.securityEvents {
		title := event.Title
		if title == "" {
			title = event.EventType
		}
		severity := event.Severity
		if severity == "" {
			severity = "info"
		}
		key := fmt.Sprintf("sec:%d", event.ID)
		if event.ID == 0 {
			key = fmt.Sprintf("sec:%s:%s:%d:%d", event.EventType, event.ApprovalID, event.time().UnixNano(), event.PID)
		}
		items = append(items, alertItem{
			key:        key,
			occurredAt: event.time(),
			severity:   severity,
			title:      title,
			message:    event.Message,
			appName:    event.ProcessName,
			rule:       event.ApprovalID,
			eventType:  event.EventType,
			pid:        event.PID,
		})
	}
	sort.SliceStable(items, func(i, j int) bool {
		if !items[i].occurredAt.Equal(items[j].occurredAt) {
			return items[i].occurredAt.After(items[j].occurredAt)
		}
		return items[i].key < items[j].key
	})
	return items
}

func (m *model) visibleAlertItems() []alertItem {
	items := m.alertItems()
	query := strings.ToLower(strings.TrimSpace(m.alertQuery))
	if query == "" {
		return items
	}
	filtered := make([]alertItem, 0, len(items))
	for _, item := range items {
		haystack := strings.ToLower(strings.Join([]string{
			item.title, item.message, item.appName, item.rule, item.eventType, item.severity,
		}, " "))
		if strings.Contains(haystack, query) {
			filtered = append(filtered, item)
		}
	}
	return filtered
}

func (m *model) pluginList() []contract.PluginState {
	result := make([]contract.PluginState, 0, len(m.plugins))
	for _, plugin := range m.plugins {
		result = append(result, plugin)
	}
	sort.SliceStable(result, func(i, j int) bool {
		left := strings.ToLower(pluginDisplayName(result[i]))
		right := strings.ToLower(pluginDisplayName(result[j]))
		if left != right {
			return left < right
		}
		return result[i].ID < result[j].ID
	})
	return result
}

func (m *model) selectedPlugin() (contract.PluginState, bool) {
	plugin, ok := m.plugins[m.selectedPluginID]
	return plugin, ok
}

func (m *model) pluginVisibleRows(plugin contract.PluginState, query string) []map[string]any {
	query = strings.ToLower(strings.TrimSpace(query))
	if query == "" {
		return plugin.Rows
	}
	columns := make([]string, 0)
	if plugin.UI.Table != nil {
		for _, column := range plugin.UI.Table.Columns {
			columns = append(columns, column.Key)
		}
	}
	result := make([]map[string]any, 0, len(plugin.Rows))
	for _, row := range plugin.Rows {
		if row == nil {
			continue
		}
		matched := false
		if len(columns) > 0 {
			for _, key := range columns {
				if strings.Contains(strings.ToLower(sanitizeText(formatAny(row[key]))), query) {
					matched = true
					break
				}
			}
		} else {
			for _, value := range row {
				if strings.Contains(strings.ToLower(sanitizeText(formatAny(value))), query) {
					matched = true
					break
				}
			}
		}
		if matched {
			result = append(result, row)
		}
	}
	return result
}

func (m *model) ensureSelections() {
	processes := m.processRows()
	selectedFound := false
	for _, process := range processes {
		if process.PID == m.selectedPID {
			selectedFound = true
			break
		}
	}
	if !selectedFound {
		if len(processes) > 0 {
			m.selectedPID = processes[0].PID
		} else {
			m.selectedPID = 0
		}
	}

	alerts := m.visibleAlertItems()
	selectedAlertFound := false
	for _, alert := range alerts {
		if alert.key == m.selectedAlert {
			selectedAlertFound = true
			break
		}
	}
	if !selectedAlertFound {
		if len(alerts) > 0 {
			m.selectedAlert = alerts[0].key
		} else {
			m.selectedAlert = ""
		}
	}

	approvals := m.pendingApprovals()
	approvalFound := false
	for _, approval := range approvals {
		if approval.ApprovalID == m.selectedApproval {
			approvalFound = true
			break
		}
	}
	if !approvalFound {
		if len(approvals) > 0 {
			m.selectedApproval = approvals[0].ApprovalID
		} else {
			m.selectedApproval = ""
		}
	}

	plugins := m.pluginList()
	pluginFound := false
	for _, plugin := range plugins {
		if plugin.ID == m.selectedPluginID {
			pluginFound = true
			break
		}
	}
	if !pluginFound {
		if len(plugins) > 0 {
			m.selectedPluginID = plugins[0].ID
		} else {
			m.selectedPluginID = ""
		}
		m.pluginActionIndex = 0
		m.pluginRowOffset = 0
		m.pluginQuery = ""
		m.confirmPluginKey = ""
	}
	if plugin, ok := m.selectedPlugin(); ok {
		actions := len(plugin.UI.Actions)
		if actions == 0 {
			m.pluginActionIndex = 0
		} else if m.pluginActionIndex >= actions {
			m.pluginActionIndex = actions - 1
		} else if m.pluginActionIndex < 0 {
			m.pluginActionIndex = 0
		}
	} else {
		m.pluginActionIndex = 0
	}
	if plugin, ok := m.selectedPlugin(); ok {
		rows := m.pluginVisibleRows(plugin, m.pluginQuery)
		maxOffset := len(rows) - 1
		if maxOffset < 0 {
			maxOffset = 0
		}
		if m.pluginRowOffset > maxOffset {
			m.pluginRowOffset = maxOffset
		}
		if m.pluginRowOffset < 0 {
			m.pluginRowOffset = 0
		}
	}
}

func (m *model) moveProcess(delta int) {
	rows := m.processRows()
	if len(rows) == 0 {
		m.selectedPID = 0
		return
	}
	index := 0
	for i, row := range rows {
		if row.PID == m.selectedPID {
			index = i
			break
		}
	}
	index += delta
	if index < 0 {
		index = 0
	}
	if index >= len(rows) {
		index = len(rows) - 1
	}
	m.selectedPID = rows[index].PID
}

func (m *model) moveAlert(delta int) {
	rows := m.visibleAlertItems()
	if len(rows) == 0 {
		m.selectedAlert = ""
		return
	}
	index := 0
	for i, row := range rows {
		if row.key == m.selectedAlert {
			index = i
			break
		}
	}
	index += delta
	if index < 0 {
		index = 0
	}
	if index >= len(rows) {
		index = len(rows) - 1
	}
	m.selectedAlert = rows[index].key
}

func (m *model) moveApproval(delta int) {
	rows := m.pendingApprovals()
	if len(rows) == 0 {
		m.selectedApproval = ""
		return
	}
	index := 0
	for i, row := range rows {
		if row.ApprovalID == m.selectedApproval {
			index = i
			break
		}
	}
	index += delta
	if index < 0 {
		index = 0
	}
	if index >= len(rows) {
		index = len(rows) - 1
	}
	m.selectedApproval = rows[index].ApprovalID
}

func (m *model) selectPluginIndex(index int) {
	plugins := m.pluginList()
	if len(plugins) == 0 {
		m.selectedPluginID = ""
		return
	}
	if index < 0 {
		index = 0
	}
	if index >= len(plugins) {
		index = len(plugins) - 1
	}
	if plugins[index].ID == m.selectedPluginID {
		return
	}
	m.selectedPluginID = plugins[index].ID
	m.pluginActionIndex = 0
	m.pluginQuery = ""
	m.pluginRowOffset = 0
	m.confirmPluginKey = ""
}

func (m *model) movePlugin(delta int) {
	plugins := m.pluginList()
	if len(plugins) == 0 {
		return
	}
	index := 0
	for i, plugin := range plugins {
		if plugin.ID == m.selectedPluginID {
			index = i
			break
		}
	}
	m.selectPluginIndex(index + delta)
}

func (m *model) cyclePluginAction(delta int) {
	plugin, ok := m.selectedPlugin()
	if !ok || len(plugin.UI.Actions) == 0 {
		return
	}
	count := len(plugin.UI.Actions)
	m.pluginActionIndex = (m.pluginActionIndex + delta + count) % count
	m.confirmPluginKey = ""
}

func (m *model) switchTab(tab int) {
	if tab < 0 || tab >= tabCount {
		return
	}
	m.tab = tab
	m.searchMode = false
	m.help = false
	m.confirmPluginKey = ""
	m.ensureSelections()
}

func (m *model) currentQuery() string {
	switch m.tab {
	case tabProcesses:
		return m.processQuery
	case tabAlerts:
		return m.alertQuery
	case tabPlugins:
		return m.pluginQuery
	default:
		return ""
	}
}

func (m *model) setCurrentQuery(value string) {
	switch m.tab {
	case tabProcesses:
		m.processQuery = value
	case tabAlerts:
		m.alertQuery = value
	case tabPlugins:
		m.pluginQuery = value
		m.pluginRowOffset = 0
	}
}

func (m *model) moveSelection(delta int) {
	switch m.tab {
	case tabProcesses:
		m.moveProcess(delta)
	case tabAlerts:
		m.moveAlert(delta)
	case tabDefense:
		m.moveApproval(delta)
	case tabPlugins:
		m.movePlugin(delta)
	}
}

func (m *model) pageSelection(direction int) {
	switch m.tab {
	case tabProcesses:
		m.moveProcess(direction * 10)
	case tabAlerts:
		m.moveAlert(direction * 10)
	case tabDefense:
		m.moveApproval(direction * 5)
	case tabPlugins:
		m.pluginRowOffset += direction * 8
		if m.pluginRowOffset < 0 {
			m.pluginRowOffset = 0
		}
	}
}

func (m *model) homeEndSelection(end bool) {
	switch m.tab {
	case tabProcesses:
		rows := m.processRows()
		if len(rows) > 0 {
			if end {
				m.selectedPID = rows[len(rows)-1].PID
			} else {
				m.selectedPID = rows[0].PID
			}
		}
	case tabAlerts:
		rows := m.visibleAlertItems()
		if len(rows) > 0 {
			if end {
				m.selectedAlert = rows[len(rows)-1].key
			} else {
				m.selectedAlert = rows[0].key
			}
		}
	case tabDefense:
		rows := m.pendingApprovals()
		if len(rows) > 0 {
			if end {
				m.selectedApproval = rows[len(rows)-1].ApprovalID
			} else {
				m.selectedApproval = rows[0].ApprovalID
			}
		}
	case tabPlugins:
		plugins := m.pluginList()
		if len(plugins) > 0 {
			if end {
				m.selectPluginIndex(len(plugins) - 1)
			} else {
				m.selectPluginIndex(0)
			}
		}
	}
}

func (m *model) HandleKey(key keyEvent) (bool, *uiCommand) {
	if key.kind == keyCtrlC {
		return true, nil
	}
	if m.help {
		m.help = false
		return false, nil
	}
	if m.searchMode {
		m.handleSearchKey(key)
		return false, nil
	}
	if key.kind == keyRune {
		switch key.ch {
		case '?':
			m.help = true
			return false, nil
		case 'q', 'Q':
			return true, nil
		case 'r':
			return false, &uiCommand{kind: cmdRefresh}
		case '/':
			if m.tab == tabDefense {
				m.setToast("Filter is not available on the Active Defense tab.", "info")
				return false, nil
			}
			m.searchMode = true
			return false, nil
		case '1', '2', '3', '4':
			m.switchTab(int(key.ch - '1'))
			return false, nil
		}
	}
	if m.confirmPluginKey != "" && key.kind != keyEnter {
		m.confirmPluginKey = ""
	}

	switch key.kind {
	case keyTab:
		m.switchTab((m.tab + 1) % tabCount)
		return false, nil
	case keyShiftTab:
		m.switchTab((m.tab + tabCount - 1) % tabCount)
		return false, nil
	case keyUp:
		m.moveSelection(-1)
		m.ensureSelections()
		return false, nil
	case keyDown:
		m.moveSelection(1)
		m.ensureSelections()
		return false, nil
	case keyPgUp:
		m.pageSelection(-1)
		m.ensureSelections()
		return false, nil
	case keyPgDn:
		m.pageSelection(1)
		m.ensureSelections()
		return false, nil
	case keyHome:
		m.homeEndSelection(false)
		m.ensureSelections()
		return false, nil
	case keyEnd:
		m.homeEndSelection(true)
		m.ensureSelections()
		return false, nil
	case keyLeft:
		if m.tab == tabPlugins {
			m.cyclePluginAction(-1)
		}
		return false, nil
	case keyRight:
		if m.tab == tabPlugins {
			m.cyclePluginAction(1)
		}
		return false, nil
	case keyEnter:
		if m.tab == tabPlugins {
			command := m.activatePluginAction()
			m.ensureSelections()
			return false, command
		}
		return false, nil
	}

	if key.kind == keyRune {
		command := m.handleActionKey(key.ch)
		m.ensureSelections()
		return false, command
	}
	return false, nil
}

func (m *model) handleSearchKey(key keyEvent) {
	switch key.kind {
	case keyEnter:
		m.searchMode = false
	case keyEsc:
		m.setCurrentQuery("")
		m.searchMode = false
		m.ensureSelections()
	case keyBackspace:
		runes := []rune(m.currentQuery())
		if len(runes) > 0 {
			m.setCurrentQuery(string(runes[:len(runes)-1]))
			m.ensureSelections()
		}
	case keyUp:
		m.moveSelection(-1)
		m.ensureSelections()
	case keyDown:
		m.moveSelection(1)
		m.ensureSelections()
	case keyRune:
		if key.ch >= 0x20 && key.ch != 0x7f && runeLen(m.currentQuery()) < 80 {
			m.setCurrentQuery(m.currentQuery() + string(key.ch))
			m.ensureSelections()
		}
	}
}

func (m *model) handleActionKey(ch rune) *uiCommand {
	switch m.tab {
	case tabProcesses:
		switch ch {
		case 'k', 'K':
			return m.processAction(contract.CommandTerminate)
		case 's', 'S':
			return m.processAction(contract.CommandSuspend)
		case 'u', 'U':
			return m.processAction(contract.CommandResume)
		case 'x', 'X':
			return m.processAction(contract.CommandQuarantine)
		}
	case tabDefense:
		switch ch {
		case 'a', 'A':
			return m.approvalAction(contract.CommandAllowExecution)
		case 'd', 'D':
			return m.approvalAction(contract.CommandDenyExecution)
		case 'w', 'W':
			return m.approvalAction(actionWhitelist)
		case 'k', 'K':
			return m.approvalAction(contract.CommandTerminate)
		}
	case tabPlugins:
		switch ch {
		case '[':
			m.cyclePluginAction(-1)
		case ']':
			m.cyclePluginAction(1)
		}
	}
	return nil
}

func (m *model) processAction(action string) *uiCommand {
	process, ok := m.selectedProcess()
	if !ok {
		m.setToast("Select a process first.", "info")
		return nil
	}
	appName := strings.TrimSpace(process.AppName)
	if appName == "" {
		appName = "unknown"
	}
	label := fmt.Sprintf("%s (PID %d)", appName, process.PID)
	switch action {
	case contract.CommandTerminate:
		return m.controlAction(action, process.PID, appName, "",
			"Terminated "+label, "Terminate failed")
	case contract.CommandSuspend:
		return m.controlAction(action, process.PID, appName, "",
			"Suspended "+label, "Suspend failed")
	case contract.CommandResume:
		return m.controlAction(action, process.PID, appName, "",
			"Resumed "+label, "Resume failed")
	case contract.CommandQuarantine:
		return m.controlAction(action, process.PID, appName, "",
			"Quarantined "+label, "Quarantine failed")
	default:
		return nil
	}
}

func (m *model) approvalAction(action string) *uiCommand {
	approvals := m.pendingApprovals()
	if len(approvals) == 0 {
		m.setToast("There are no pending execution approvals.", "info")
		return nil
	}
	var selected eventRecord
	found := false
	for _, approval := range approvals {
		if approval.ApprovalID == m.selectedApproval {
			selected = approval
			found = true
			break
		}
	}
	if !found {
		selected = approvals[0]
		m.selectedApproval = selected.ApprovalID
	}
	appName := strings.TrimSpace(selected.ProcessName)
	if appName == "" {
		appName = "pending-process"
	}
	label := fmt.Sprintf("%s (PID %d)", appName, selected.PID)
	switch action {
	case contract.CommandAllowExecution:
		return m.controlAction(action, selected.PID, appName, selected.ApprovalID,
			"Execution approved for "+label, "Approval failed")
	case contract.CommandDenyExecution:
		return m.controlAction(action, selected.PID, appName, selected.ApprovalID,
			"Execution denied for "+label, "Denial failed")
	case actionWhitelist:
		return m.controlAction(action, selected.PID, appName, selected.ApprovalID,
			"Whitelisted "+label, "Whitelist failed")
	case contract.CommandTerminate:
		return m.controlAction(action, selected.PID, appName, selected.ApprovalID,
			"Terminated "+label, "Terminate failed")
	default:
		return nil
	}
}

func (m *model) controlAction(action string, pid uint32, appName, approvalID, success, failure string) *uiCommand {
	if !m.capabilities.ProcessControl {
		m.setToast("Process control is unavailable. Start Sentinel Monitor with the launcher and a saved agent token.", "error")
		return nil
	}
	if pid <= 4 && approvalID == "" {
		m.setToast("This process cannot be controlled.", "error")
		return nil
	}
	key := "control:" + action + ":" + strconv.FormatUint(uint64(pid), 10) + ":" + approvalID
	if m.inflight[key] {
		m.setToast("This action is already in progress.", "info")
		return nil
	}
	m.inflight[key] = true
	return &uiCommand{
		kind:           cmdControl,
		key:            key,
		control:        controlRequest{Action: action, PID: pid, AppName: appName, ApprovalID: approvalID},
		successMessage: success,
		failureLabel:   failure,
	}
}

func (m *model) activatePluginAction() *uiCommand {
	plugin, ok := m.selectedPlugin()
	if !ok {
		m.setToast("No plugin is selected.", "info")
		return nil
	}
	displayName := pluginDisplayName(plugin)
	if plugin.Status != contract.PluginStatusOnline {
		m.setToast(displayName+" is offline.", "warning")
		return nil
	}
	if len(plugin.UI.Actions) == 0 {
		m.setToast(displayName+" does not declare any actions.", "info")
		return nil
	}
	if m.pluginActionIndex < 0 {
		m.pluginActionIndex = 0
	}
	if m.pluginActionIndex >= len(plugin.UI.Actions) {
		m.pluginActionIndex = len(plugin.UI.Actions) - 1
	}
	action := plugin.UI.Actions[m.pluginActionIndex]
	key := "plugin:" + plugin.ID + ":" + action.ID
	if m.confirmPluginKey != key {
		if action.Confirm != nil {
			confirmText := localizedText(*action.Confirm)
			if strings.TrimSpace(confirmText) != "" {
				m.confirmPluginKey = key
				m.setToast("Press Enter again to confirm: "+confirmText, "warning")
				return nil
			}
		}
	}
	m.confirmPluginKey = ""
	if m.inflight[key] {
		m.setToast("This plugin action is already running.", "info")
		return nil
	}
	m.inflight[key] = true
	actionLabel := localizedText(action.Label)
	if strings.TrimSpace(actionLabel) == "" {
		actionLabel = action.ID
	}
	return &uiCommand{
		kind:         cmdPlugin,
		key:          key,
		pluginID:     plugin.ID,
		pluginName:   displayName,
		actionID:     action.ID,
		actionLabel:  actionLabel,
		failureLabel: "Plugin action failed",
	}
}

func (m *model) HandleCommandResult(command uiCommand, err error, response pluginActionResponse) {
	if command.key != "" {
		delete(m.inflight, command.key)
	}
	if err != nil {
		m.setToast(command.failureLabel+": "+err.Error(), "error")
		m.ensureSelections()
		return
	}
	switch command.kind {
	case cmdControl:
		if command.control.ApprovalID != "" {
			m.resolvedApprovals[command.control.ApprovalID] = true
		}
		if command.control.Action == actionWhitelist {
			m.whitelistCount++
		}
		m.setToast(command.successMessage, "success")
	case cmdPlugin:
		message := strings.TrimSpace(response.message())
		if message != "" {
			m.setToast(command.pluginName+": "+message, "success")
		} else {
			m.setToast(command.pluginName+": "+command.actionLabel+" completed", "success")
		}
	}
	m.ensureSelections()
}

func (m *model) clearInFlight() {
	for key := range m.inflight {
		delete(m.inflight, key)
	}
}

func localizedText(text contract.LocalizedText) string {
	if strings.TrimSpace(text.En) != "" {
		return strings.TrimSpace(text.En)
	}
	return strings.TrimSpace(text.Tr)
}

func pluginDisplayName(plugin contract.PluginState) string {
	if title := localizedText(plugin.UI.TabTitle); title != "" {
		return title
	}
	if strings.TrimSpace(plugin.Name) != "" {
		return strings.TrimSpace(plugin.Name)
	}
	return plugin.ID
}
