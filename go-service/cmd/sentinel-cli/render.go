package main

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"supheli-aktivite-araci/go-service/internal/contract"
)

const (
	ansiReset   = "\x1b[0m"
	ansiBold    = "\x1b[1m"
	ansiDim     = "\x1b[2m"
	ansiReverse = "\x1b[7m"
	ansiCyan    = "\x1b[36m"
	ansiGreen   = "\x1b[32m"
	ansiYellow  = "\x1b[33m"
	ansiRed     = "\x1b[31m"
	ansiMagenta = "\x1b[35m"
)

type lineBuilder struct {
	builder  strings.Builder
	width    int
	maxWidth int
}

func newLine(width int) *lineBuilder {
	return &lineBuilder{maxWidth: width}
}

func (l *lineBuilder) add(text, style string) {
	if l.width >= l.maxWidth {
		return
	}
	text = sanitizeText(text)
	remaining := l.maxWidth - l.width
	text = truncateRunes(text, remaining)
	if text == "" {
		return
	}
	if style != "" {
		l.builder.WriteString(style)
	}
	l.builder.WriteString(text)
	if style != "" {
		l.builder.WriteString(ansiReset)
	}
	l.width += runeLen(text)
}

func (l *lineBuilder) addFixed(text string, width int, alignRight bool, style string) {
	if width <= 0 {
		return
	}
	text = sanitizeText(text)
	text = truncateRunes(text, width)
	if missing := width - runeLen(text); missing > 0 {
		padding := strings.Repeat(" ", missing)
		if alignRight {
			text = padding + text
		} else {
			text = text + padding
		}
	}
	l.add(text, style)
}

func (l *lineBuilder) String() string {
	return l.builder.String()
}

func renderScreen(m *model, width, height int) string {
	if width < 40 {
		width = 40
	}
	if height < 12 {
		height = 12
	}
	lines := make([]string, 0, height)
	lines = append(lines, renderHeaderLine(m, width))
	lines = append(lines, renderTabLine(m, width))
	separator := newLine(width)
	separator.add(strings.Repeat("-", width), ansiDim)
	lines = append(lines, separator.String())

	contentHeight := height - 5
	if contentHeight < 3 {
		contentHeight = 3
	}
	var body []string
	if m.help {
		body = renderHelpBody(width)
	} else {
		switch m.tab {
		case tabProcesses:
			body = renderProcessesBody(m, width, contentHeight)
		case tabAlerts:
			body = renderAlertsBody(m, width, contentHeight)
		case tabDefense:
			body = renderDefenseBody(m, width, contentHeight)
		case tabPlugins:
			body = renderPluginsBody(m, width, contentHeight)
		}
	}
	if len(body) > contentHeight {
		body = body[:contentHeight]
	}
	lines = append(lines, body...)
	for len(lines) < height-2 {
		lines = append(lines, "")
	}
	lines = append(lines, renderToastLine(m, width))
	if m.help {
		lines = append(lines, singleLine("Press any key to close help.", ansiDim, width))
	} else {
		lines = append(lines, renderKeysLine(m, width))
	}
	if len(lines) > height {
		lines = lines[:height]
	}

	var output strings.Builder
	output.WriteString("\x1b[H")
	for index, line := range lines {
		output.WriteString("\x1b[2K")
		output.WriteString(line)
		if index < len(lines)-1 {
			output.WriteString("\r\n")
		}
	}
	return output.String()
}

func singleLine(text, style string, width int) string {
	line := newLine(width)
	line.add(text, style)
	return line.String()
}

func renderHeaderLine(m *model, width int) string {
	line := newLine(width)
	line.add(" SENTINEL MONITOR ", ansiBold+ansiCyan)
	if m.mode != "" {
		style := ansiBold + ansiMagenta
		if m.mode == "STANDALONE" {
			style = ansiBold + ansiYellow
		}
		line.add(" "+m.mode+" ", style)
	}
	if m.connected {
		line.add(" LIVE ", ansiBold+ansiGreen)
	} else {
		line.add(" OFFLINE ", ansiBold+ansiRed)
	}
	line.add("  User: "+m.username, ansiDim)
	if m.lastUpdate.IsZero() {
		line.add("  Updated: waiting", ansiDim)
	} else {
		line.add("  Updated: "+formatTimeOfDay(m.lastUpdate), ansiDim)
	}
	if !m.lastRefresh.IsZero() {
		line.add("  Refreshed: "+formatTimeOfDay(m.lastRefresh), ansiDim)
	}
	return line.String()
}

func renderTabLine(m *model, width int) string {
	line := newLine(width)
	tabs := []struct {
		label string
		count int
	}{
		{label: "1 Processes", count: len(m.metrics)},
		{label: "2 Alerts", count: len(m.alertItems())},
		{label: "3 Active Defense", count: len(m.pendingApprovals())},
		{label: "4 Plugins", count: len(m.plugins)},
	}
	for index, tab := range tabs {
		text := fmt.Sprintf(" %s (%d) ", tab.label, tab.count)
		style := ansiDim
		if index == m.tab {
			style = ansiBold + ansiReverse
		}
		if index > 0 {
			line.add(" ", "")
		}
		line.add(text, style)
	}
	return line.String()
}

func renderToastLine(m *model, width int) string {
	if m.toast != "" {
		return singleLine(m.toast, toneStyle(m.toastTone), width)
	}
	if !m.connected {
		message := strings.TrimSpace(m.wsMessage)
		if message == "" {
			message = "Connecting to Sentinel Monitor..."
		}
		return singleLine("! "+message, ansiYellow, width)
	}
	line := newLine(width)
	line.add("Connected", ansiGreen)
	line.add("  Agent token ready for protected actions.", ansiDim)
	return line.String()
}

func renderKeysLine(m *model, width int) string {
	if m.searchMode {
		prompt := fmt.Sprintf("Filter %s (Enter apply, Esc clear): %s_", tabName(m.tab), m.currentQuery())
		return singleLine(prompt, ansiBold+ansiCyan, width)
	}
	help := ""
	switch m.tab {
	case tabProcesses:
		help = "Up/Down move  PgUp/PgDn page  / filter  r refresh  ? help  K terminate  S suspend  U resume  X quarantine  q quit"
	case tabAlerts:
		help = "Up/Down move  PgUp/PgDn page  / filter  r refresh  ? help  q quit"
	case tabDefense:
		help = "Up/Down select  A allow  D deny  W whitelist  K terminate  r refresh  ? help  q quit"
	case tabPlugins:
		help = "Up/Down plugin  [ ] action  Enter run  PgUp/PgDn rows  / filter  r refresh  ? help  q quit"
	}
	return singleLine(help, ansiDim, width)
}

func tabName(tab int) string {
	switch tab {
	case tabProcesses:
		return "Processes"
	case tabAlerts:
		return "Alerts"
	case tabDefense:
		return "Active Defense"
	case tabPlugins:
		return "Plugins"
	default:
		return ""
	}
}

func toneStyle(tone string) string {
	switch tone {
	case "error":
		return ansiBold + ansiRed
	case "warning":
		return ansiBold + ansiYellow
	case "success":
		return ansiBold + ansiGreen
	case "info":
		return ansiBold + ansiCyan
	default:
		return ""
	}
}

func severityStyle(severity string) string {
	switch normalizeSeverity(severity) {
	case "critical":
		return ansiBold + ansiRed
	case "high":
		return ansiRed
	case "warning":
		return ansiYellow
	case "low":
		return ansiGreen
	default:
		return ansiCyan
	}
}

type processLayout struct {
	showDiskNet bool
	showRemote  bool
	appWidth    int
}

func layoutProcesses(width int) processLayout {
	layout := processLayout{
		showDiskNet: width >= 76,
		showRemote:  width >= 100,
	}
	columns := []int{2, 7, 0, 7, 8}
	if layout.showDiskNet {
		columns = append(columns, 15, 15)
	}
	if layout.showRemote {
		columns = append(columns, 24)
	}
	fixed := 0
	for _, column := range columns {
		fixed += column
	}
	fixed += len(columns) - 1
	layout.appWidth = width - fixed
	if layout.appWidth < 8 {
		layout.appWidth = 8
	}
	return layout
}

func renderProcessHeader(width int, layout processLayout) string {
	line := newLine(width)
	style := ansiDim + ansiBold
	line.addFixed("  ", 2, false, "")
	line.add(" ", style)
	line.addFixed("PID", 7, true, style)
	line.add(" ", style)
	line.addFixed("APP", layout.appWidth, false, style)
	line.add(" ", style)
	line.addFixed("CPU%", 7, true, style)
	line.add(" ", style)
	line.addFixed("RAM MB", 8, true, style)
	if layout.showDiskNet {
		line.add(" ", style)
		line.addFixed("DISK R/W", 15, false, style)
		line.add(" ", style)
		line.addFixed("NET S/R", 15, false, style)
	}
	if layout.showRemote {
		line.add(" ", style)
		line.addFixed("REMOTE", 24, false, style)
	}
	return line.String()
}

func renderProcessRow(metric contract.ProcessMetrics, selected bool, width int, layout processLayout) string {
	line := newLine(width)
	marker := "  "
	rowStyle := ""
	if selected {
		marker = "> "
		rowStyle = ansiBold + ansiCyan
	}
	line.add(marker, ansiBold+ansiCyan)
	line.add(" ", "")
	line.addFixed(strconv.FormatUint(uint64(metric.PID), 10), 7, true, rowStyle)
	line.add(" ", "")
	line.addFixed(metric.AppName, layout.appWidth, false, rowStyle)
	line.add(" ", "")
	line.addFixed(formatPercent(metric.CPUPercent), 7, true, rowStyle)
	line.add(" ", "")
	line.addFixed(formatDecimal(metric.RAMMB), 8, true, rowStyle)
	if layout.showDiskNet {
		line.add(" ", "")
		disk := formatRate(metric.DiskReadBytesPerSec) + "/" + formatRate(metric.DiskWriteBytesPerSec)
		line.addFixed(disk, 15, false, rowStyle)
		line.add(" ", "")
		network := formatBytesCompact(float64(metric.BytesSent)) + "/" + formatBytesCompact(float64(metric.BytesRecv))
		line.addFixed(network, 15, false, rowStyle)
	}
	if layout.showRemote {
		line.add(" ", "")
		line.addFixed(remoteSummary(metric), 24, false, rowStyle)
	}
	return line.String()
}

func renderProcessesBody(m *model, width, contentHeight int) []string {
	rows := m.processRows()
	lines := make([]string, 0, contentHeight)
	summary := newLine(width)
	summary.add("System  ", ansiBold)
	if latest, ok := m.latestSystemMetric(); ok {
		summary.add("CPU "+formatPercent(latest.SystemCPUPercent), "")
		summary.add("  RAM "+fmt.Sprintf("%.0f MB", latest.SystemRAMMB), "")
		summary.add("  Disk "+formatPercent(latest.SystemDiskPercent), "")
		summary.add("  R/W "+formatRateVerbose(latest.SystemDiskReadBPS)+" / "+formatRateVerbose(latest.SystemDiskWriteBPS), "")
		temperature := "N/A"
		if latest.CPUTemperatureC != nil {
			temperature = fmt.Sprintf("%.1f C", *latest.CPUTemperatureC)
		}
		summary.add("  Temp "+temperature, "")
	} else {
		summary.add("Waiting for live metrics from the C++ agent...", ansiDim)
	}
	summary.add("  |  Processes "+strconv.Itoa(len(m.metrics)), ansiDim)
	if m.processQuery != "" {
		summary.add(fmt.Sprintf("  |  Filter: %s (%d shown)", m.processQuery, len(rows)), ansiCyan)
	}
	lines = append(lines, summary.String())
	if contentHeight <= 1 {
		return lines
	}

	layout := layoutProcesses(width)
	lines = append(lines, renderProcessHeader(width, layout))
	if contentHeight <= 2 {
		return lines
	}

	if len(rows) == 0 {
		message := "No process metrics received yet."
		if m.processQuery != "" {
			message = "No processes match the current filter."
		}
		lines = append(lines, singleLine("  "+message, ansiDim, width))
		return lines
	}

	visibleRows := contentHeight - 2
	if visibleRows < 1 {
		visibleRows = 1
	}
	selectedIndex := 0
	for index, row := range rows {
		if row.PID == m.selectedPID {
			selectedIndex = index
			break
		}
	}
	start := 0
	if selectedIndex >= visibleRows {
		start = selectedIndex - visibleRows + 1
	}
	if start > len(rows)-visibleRows {
		start = len(rows) - visibleRows
	}
	if start < 0 {
		start = 0
	}
	for index := start; index < len(rows) && len(lines) < contentHeight; index++ {
		lines = append(lines, renderProcessRow(rows[index], index == selectedIndex, width, layout))
	}
	return lines
}

func formatBytesCompact(bytes float64) string {
	return strings.ReplaceAll(formatBytesAmount(bytes), " ", "")
}

func remoteSummary(metric contract.ProcessMetrics) string {
	parts := make([]string, 0, len(metric.RemoteEndpoints)+len(metric.RemoteIPs))
	for _, endpoint := range metric.RemoteEndpoints {
		ip := strings.TrimSpace(endpoint.IP)
		if ip == "" {
			continue
		}
		if endpoint.Port > 0 {
			parts = append(parts, fmt.Sprintf("%s:%d", ip, endpoint.Port))
		} else {
			parts = append(parts, ip)
		}
	}
	if len(parts) == 0 {
		for _, ip := range metric.RemoteIPs {
			if trimmed := strings.TrimSpace(ip); trimmed != "" {
				parts = append(parts, trimmed)
			}
		}
	}
	if len(parts) == 0 {
		return "-"
	}
	if len(parts) > 2 {
		return strings.Join(parts[:2], ", ") + fmt.Sprintf(" +%d", len(parts)-2)
	}
	return strings.Join(parts, ", ")
}

func alertColumns(width int) (appWidth, titleWidth int) {
	appWidth = 20
	switch {
	case width < 52:
		appWidth = 5
	case width < 64:
		appWidth = 8
	case width < 80:
		appWidth = 12
	case width < 100:
		appWidth = 16
	}
	titleWidth = width - (2 + 19 + 9 + appWidth + 3)
	if titleWidth < 6 {
		titleWidth = 6
	}
	return appWidth, titleWidth
}

func renderAlertsHeader(width int) string {
	appWidth, titleWidth := alertColumns(width)
	line := newLine(width)
	style := ansiDim + ansiBold
	line.addFixed("  ", 2, false, "")
	line.add(" ", style)
	line.addFixed("TIME", 19, false, style)
	line.add(" ", style)
	line.addFixed("SEVERITY", 9, false, style)
	line.add(" ", style)
	line.addFixed("APP", appWidth, false, style)
	line.add(" ", style)
	line.addFixed("TITLE", titleWidth, false, style)
	return line.String()
}

func renderAlertRow(item alertItem, selected bool, width int) string {
	appWidth, titleWidth := alertColumns(width)
	line := newLine(width)
	marker := "  "
	rowStyle := ""
	if selected {
		marker = "> "
		rowStyle = ansiBold + ansiCyan
	}
	line.add(marker, ansiBold+ansiCyan)
	line.add(" ", "")
	line.addFixed(formatDateTime(item.occurredAt), 19, false, rowStyle)
	line.add(" ", "")
	line.addFixed(severityLabel(item.severity), 9, false, severityStyle(item.severity))
	line.add(" ", "")
	line.addFixed(item.appName, appWidth, false, rowStyle)
	line.add(" ", "")
	line.addFixed(item.title, titleWidth, false, rowStyle)
	return line.String()
}

func renderAlertsBody(m *model, width, contentHeight int) []string {
	items := m.visibleAlertItems()
	allCount := len(m.alertItems())
	lines := make([]string, 0, contentHeight)
	summary := newLine(width)
	summary.add("Security Alerts  ", ansiBold)
	summary.add(fmt.Sprintf("%d shown / %d total", len(items), allCount), "")
	if m.alertQuery != "" {
		summary.add("  |  Filter: "+m.alertQuery, ansiCyan)
	}
	summary.add("  |  History + live security events", ansiDim)
	lines = append(lines, summary.String())

	detailHeight := 6
	if contentHeight < 14 {
		detailHeight = 3
	}
	if detailHeight > contentHeight-3 {
		detailHeight = contentHeight - 3
	}
	if detailHeight < 1 {
		detailHeight = 1
	}
	tableHeight := contentHeight - 1 - detailHeight
	if tableHeight < 2 {
		tableHeight = 2
	}
	if contentHeight <= 2 {
		return lines
	}
	lines = append(lines, renderAlertsHeader(width))
	rowsHeight := tableHeight - 1
	if rowsHeight < 1 {
		rowsHeight = 1
	}

	if len(items) == 0 {
		message := "No security alerts yet."
		if m.alertQuery != "" {
			message = "No alerts match the current filter."
		}
		lines = append(lines, singleLine("  "+message, ansiDim, width))
	} else {
		selectedIndex := 0
		for index, item := range items {
			if item.key == m.selectedAlert {
				selectedIndex = index
				break
			}
		}
		start := 0
		if selectedIndex >= rowsHeight {
			start = selectedIndex - rowsHeight + 1
		}
		if start > len(items)-rowsHeight {
			start = len(items) - rowsHeight
		}
		if start < 0 {
			start = 0
		}
		for index := start; index < len(items) && index < start+rowsHeight; index++ {
			lines = append(lines, renderAlertRow(items[index], index == selectedIndex, width))
		}
	}
	for len(lines) < contentHeight-detailHeight {
		lines = append(lines, "")
	}
	detailLines := renderAlertDetail(m.selectedAlert, items, width, detailHeight)
	lines = append(lines, detailLines...)
	return lines
}

func renderAlertDetail(selectedKey string, items []alertItem, width, maxLines int) []string {
	if maxLines <= 0 {
		return nil
	}
	selected := findAlertByKey(items, selectedKey)
	if selected == nil {
		if len(items) == 0 {
			return []string{singleLine("  No alert selected.", ansiDim, width)}
		}
		selected = &items[0]
	}
	lines := make([]string, 0, maxLines)
	appendLine := func(build func(*lineBuilder)) {
		if len(lines) >= maxLines {
			return
		}
		line := newLine(width)
		build(line)
		lines = append(lines, line.String())
	}

	appendLine(func(line *lineBuilder) {
		line.add("Selected alert  ", ansiBold)
		line.add(severityLabel(selected.severity)+"  ", severityStyle(selected.severity))
		line.add(formatDateTime(selected.occurredAt), ansiDim)
	})
	if len(lines) >= maxLines {
		return lines
	}
	kind := selected.eventType
	if kind == "" {
		kind = selected.rule
	}
	appendLine(func(line *lineBuilder) {
		line.add("App: ", ansiDim)
		line.add(fallbackText(selected.appName, "-"), "")
		line.add("  |  PID: ", ansiDim)
		line.add(strconv.FormatUint(uint64(selected.pid), 10), "")
		line.add("  |  Type: ", ansiDim)
		line.add(fallbackText(kind, "-"), "")
	})
	if len(lines) >= maxLines {
		return lines
	}
	appendLine(func(line *lineBuilder) {
		line.add("Title: ", ansiDim)
		line.add(fallbackText(selected.title, "-"), ansiBold)
	})
	if len(lines) >= maxLines {
		return lines
	}
	if strings.TrimSpace(selected.message) != "" {
		wrapped := wrapText("Message: "+selected.message, width, maxLines-len(lines))
		for _, text := range wrapped {
			appendLine(func(line *lineBuilder) {
				line.add(text, "")
			})
		}
	}
	return lines
}

func findAlertByKey(items []alertItem, key string) *alertItem {
	for index := range items {
		if items[index].key == key {
			return &items[index]
		}
	}
	return nil
}

func approvalColumns(width int) (appWidth, reasonWidth int) {
	appWidth = 18
	switch {
	case width < 60:
		appWidth = 8
	case width < 76:
		appWidth = 12
	}
	reasonWidth = width - (2 + 8 + 7 + appWidth + 4)
	if reasonWidth < 8 {
		reasonWidth = 8
	}
	return appWidth, reasonWidth
}

func renderDefenseHeader(width int) string {
	appWidth, reasonWidth := approvalColumns(width)
	line := newLine(width)
	style := ansiDim + ansiBold
	line.addFixed("  ", 2, false, "")
	line.add(" ", style)
	line.addFixed("TIME", 8, false, style)
	line.add(" ", style)
	line.addFixed("PID", 7, true, style)
	line.add(" ", style)
	line.addFixed("APP", appWidth, false, style)
	line.add(" ", style)
	line.addFixed("REASON / TITLE", reasonWidth, false, style)
	return line.String()
}

func renderApprovalRow(record eventRecord, selected bool, width int) string {
	appWidth, reasonWidth := approvalColumns(width)
	line := newLine(width)
	marker := "  "
	rowStyle := ""
	if selected {
		marker = "> "
		rowStyle = ansiBold + ansiCyan
	}
	line.add(marker, ansiBold+ansiCyan)
	line.add(" ", "")
	line.addFixed(formatTimeOfDay(record.time()), 8, false, rowStyle)
	line.add(" ", "")
	line.addFixed(strconv.FormatUint(uint64(record.PID), 10), 7, true, rowStyle)
	line.add(" ", "")
	line.addFixed(record.ProcessName, appWidth, false, rowStyle)
	line.add(" ", "")
	title := record.Title
	if title == "" {
		title = record.EventType
	}
	line.addFixed(title, reasonWidth, false, rowStyle)
	return line.String()
}

func renderDefenseBody(m *model, width, contentHeight int) []string {
	approvals := m.pendingApprovals()
	lines := make([]string, 0, contentHeight)
	summary := newLine(width)
	summary.add("Active Defense  ", ansiBold)
	summary.add(fmt.Sprintf("Pending execution approvals: %d", len(approvals)), "")
	summary.add(fmt.Sprintf("  |  Whitelisted entries: %d", m.whitelistCount), ansiDim)
	if !m.capabilities.ProcessControl {
		summary.add("  |  Process control unavailable", ansiYellow)
	}
	lines = append(lines, summary.String())
	if contentHeight <= 1 {
		return lines
	}
	if len(approvals) == 0 {
		lines = append(lines, singleLine("  No pending execution approvals.", ansiGreen, width))
		lines = append(lines, singleLine("  Suspicious executions awaiting a decision will appear here; resolved incidents remain in Alerts.", ansiDim, width))
		return lines
	}

	listHeight := contentHeight / 2
	if listHeight < 3 {
		listHeight = 3
	}
	if listHeight > contentHeight-1 {
		listHeight = contentHeight - 1
	}
	detailsHeight := contentHeight - 1 - listHeight
	if detailsHeight < 1 {
		detailsHeight = 1
	}

	selectedIndex := 0
	for index, approval := range approvals {
		if approval.ApprovalID == m.selectedApproval {
			selectedIndex = index
			break
		}
	}
	lines = append(lines, renderDefenseHeader(width))
	rowsHeight := listHeight - 1
	if rowsHeight < 1 {
		rowsHeight = 1
	}
	start := 0
	if selectedIndex >= rowsHeight {
		start = selectedIndex - rowsHeight + 1
	}
	if start > len(approvals)-rowsHeight {
		start = len(approvals) - rowsHeight
	}
	if start < 0 {
		start = 0
	}
	for index := start; index < len(approvals) && index < start+rowsHeight; index++ {
		lines = append(lines, renderApprovalRow(approvals[index], index == selectedIndex, width))
	}
	for len(lines) < contentHeight-detailsHeight {
		lines = append(lines, "")
	}
	selected := approvals[selectedIndex]
	lines = append(lines, renderApprovalDetail(selected, width, detailsHeight)...)
	return lines
}

func renderApprovalDetail(record eventRecord, width, maxLines int) []string {
	if maxLines <= 0 {
		return nil
	}
	details := record.details()
	lines := make([]string, 0, maxLines)
	appendLine := func(build func(*lineBuilder)) {
		if len(lines) >= maxLines {
			return
		}
		line := newLine(width)
		build(line)
		lines = append(lines, line.String())
	}

	appendLine(func(line *lineBuilder) {
		line.add("Selected approval  ", ansiBold)
		line.add(severityLabel(record.Severity)+"  ", severityStyle(record.Severity))
		line.add(formatDateTime(record.time()), ansiDim)
	})
	appendLine(func(line *lineBuilder) {
		line.add(fmt.Sprintf("PID %d  |  App %s  |  Action %s",
			record.PID, fallbackText(record.ProcessName, "-"), fallbackText(record.ActionTaken, "-")), "")
	})
	appendLine(func(line *lineBuilder) {
		line.add("Path: ", ansiDim)
		line.add(fallbackText(details.ProcessPath, "-"), "")
	})
	appendLine(func(line *lineBuilder) {
		line.add("SHA-256: ", ansiDim)
		line.add(fallbackText(details.SHA256, "-"), "")
	})
	appendLine(func(line *lineBuilder) {
		line.add("Signature: ", ansiDim)
		line.add(fallbackText(details.SignatureStatus, "-"), "")
		if len(details.PEAnomalies) > 0 {
			line.add("  |  PE anomalies: "+strings.Join(details.PEAnomalies, ", "), ansiYellow)
		}
		if details.Decision != "" {
			line.add("  |  Decision: "+details.Decision, "")
		}
	})
	if len(lines) >= maxLines {
		return lines
	}
	title := fallbackText(record.Title, "Suspicious execution pending approval")
	reason := details.Reason
	if reason == "" {
		reason = record.Message
	}
	text := title
	if reason != "" {
		text += " - " + reason
	}
	for _, wrapped := range wrapText(text, width, maxLines-len(lines)) {
		appendLine(func(line *lineBuilder) {
			line.add(wrapped, ansiBold)
		})
	}
	return lines
}

func fallbackText(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return strings.TrimSpace(value)
}

func pluginActionLabel(action contract.PluginAction) string {
	label := localizedText(action.Label)
	if label == "" {
		label = action.ID
	}
	return label
}

func pluginCardLines(plugin contract.PluginState, width, maxLines int) []string {
	if maxLines <= 0 {
		return nil
	}
	parts := make([]string, 0)
	if len(plugin.UI.Cards) > 0 {
		for _, definition := range plugin.UI.Cards {
			value, ok := plugin.Cards[definition.ID]
			if !ok {
				continue
			}
			label := localizedText(definition.Label)
			if label == "" {
				label = definition.ID
			}
			text := label + ": " + formatAny(value)
			if strings.TrimSpace(definition.Unit) != "" {
				text += " " + definition.Unit
			}
			parts = append(parts, text)
		}
	}
	if len(parts) == 0 {
		keys := make([]string, 0, len(plugin.Cards))
		for key := range plugin.Cards {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			parts = append(parts, key+": "+formatAny(plugin.Cards[key]))
		}
	}
	if len(parts) == 0 {
		return nil
	}
	return wrapText(strings.Join(parts, "  |  "), width, maxLines)
}

func pluginTableDefinitions(plugin contract.PluginState, rows []map[string]any) []contract.PluginTableColumn {
	if plugin.UI.Table != nil && len(plugin.UI.Table.Columns) > 0 {
		return plugin.UI.Table.Columns
	}
	if len(rows) == 0 {
		return nil
	}
	seen := make(map[string]bool)
	keys := make([]string, 0)
	for _, row := range rows {
		for key := range row {
			if !seen[key] {
				seen[key] = true
				keys = append(keys, key)
			}
		}
	}
	sort.Strings(keys)
	columns := make([]contract.PluginTableColumn, 0, len(keys))
	for _, key := range keys {
		columns = append(columns, contract.PluginTableColumn{
			Key:   key,
			Label: contract.LocalizedText{En: key, Tr: key},
		})
	}
	return columns
}

func pluginColumnWidths(columns []contract.PluginTableColumn, rows []map[string]any, width int) []int {
	count := len(columns)
	if count == 0 {
		return nil
	}
	desired := make([]int, count)
	sumDesired := 0
	for index, column := range columns {
		label := localizedText(column.Label)
		if label == "" {
			label = column.Key
		}
		maxLength := runeLen(sanitizeText(label))
		for _, row := range rows {
			cell := sanitizeText(formatAny(row[column.Key]))
			if length := runeLen(cell); length > maxLength {
				maxLength = length
			}
		}
		if maxLength < 4 {
			maxLength = 4
		}
		if maxLength > 36 {
			maxLength = 36
		}
		desired[index] = maxLength
		sumDesired += maxLength
	}
	separators := count - 1
	available := width - separators
	if available < count {
		available = count
	}
	widths := make([]int, count)
	minWidth := 3
	if available < count*minWidth {
		minWidth = 1
	}
	used := 0
	for index := range widths {
		share := available * desired[index] / sumDesired
		if share < minWidth {
			share = minWidth
		}
		widths[index] = share
		used += share
	}
	for used > available {
		widest := 0
		for index := 1; index < count; index++ {
			if widths[index] > widths[widest] {
				widest = index
			}
		}
		if widths[widest] <= minWidth {
			break
		}
		widths[widest]--
		used--
	}
	for used < available {
		widest := 0
		for index := 1; index < count; index++ {
			if widths[index] > widths[widest] {
				widest = index
			}
		}
		widths[widest]++
		used++
	}
	return widths
}

func pluginCell(row map[string]any, key string) string {
	value, ok := row[key]
	if !ok {
		return "-"
	}
	text := strings.TrimSpace(sanitizeText(formatAny(value)))
	if text == "" {
		return "-"
	}
	return text
}

func renderPluginsBody(m *model, width, contentHeight int) []string {
	plugins := m.pluginList()
	lines := make([]string, 0, contentHeight)
	if len(plugins) == 0 {
		lines = append(lines, singleLine("No plugins connected. Plugins are started and supervised by SentinelLauncher.", ansiDim, width))
		return lines
	}
	selectedIndex := 0
	for index, plugin := range plugins {
		if plugin.ID == m.selectedPluginID {
			selectedIndex = index
			break
		}
	}
	plugin := plugins[selectedIndex]

	summary := newLine(width)
	summary.add(fmt.Sprintf("Plugins (%d)  ", len(plugins)), ansiBold)
	summary.add(fmt.Sprintf("Selected %d/%d: ", selectedIndex+1, len(plugins)), ansiDim)
	summary.add(pluginDisplayName(plugin)+" ", ansiBold+ansiCyan)
	status := fallbackText(plugin.Status, contract.PluginStatusOffline)
	statusStyleValue := ansiGreen
	if plugin.Status != contract.PluginStatusOnline {
		statusStyleValue = ansiRed
	}
	summary.add("["+status+"]", statusStyleValue)
	summary.add("  (Up/Down switch plugin)", ansiDim)
	lines = append(lines, summary.String())
	if contentHeight <= 1 {
		return lines
	}

	meta := newLine(width)
	meta.add("Version "+fallbackText(plugin.Version, "-"), ansiDim)
	if !plugin.LastSeen.IsZero() {
		meta.add("  |  Last seen "+formatDateTime(plugin.LastSeen)+" ("+formatAge(m.now, plugin.LastSeen)+")", ansiDim)
	}
	if plugin.Timestamp != "" {
		meta.add("  |  Data "+plugin.Timestamp, ansiDim)
	}
	lines = append(lines, meta.String())

	cardLines := pluginCardLines(plugin, width, 2)
	for _, cardLine := range cardLines {
		if len(lines) >= contentHeight {
			return lines
		}
		lines = append(lines, singleLine("  "+cardLine, "", width))
	}

	if len(lines) < contentHeight {
		actionLine := newLine(width)
		actionLine.add("Action: ", ansiBold)
		if len(plugin.UI.Actions) == 0 {
			actionLine.add("none", ansiDim)
		} else {
			index := m.pluginActionIndex
			if index < 0 {
				index = 0
			}
			if index >= len(plugin.UI.Actions) {
				index = len(plugin.UI.Actions) - 1
			}
			actionLine.add(fmt.Sprintf("%d/%d ", index+1, len(plugin.UI.Actions)), ansiDim)
			actionLine.add(pluginActionLabel(plugin.UI.Actions[index]), ansiBold+ansiReverse)
			actionLine.add("  ([ ] or Left/Right change, Enter run)", ansiDim)
		}
		lines = append(lines, actionLine.String())
	}
	if len(plugin.UI.Actions) > 1 && contentHeight-len(lines) > 3 {
		availableLine := newLine(width)
		availableLine.add("Available: ", ansiDim)
		for index, action := range plugin.UI.Actions {
			if index > 0 {
				availableLine.add(" | ", ansiDim)
			}
			style := ansiDim
			if index == m.pluginActionIndex {
				style = ansiCyan
			}
			availableLine.add(pluginActionLabel(action), style)
		}
		lines = append(lines, availableLine.String())
	}

	rows := m.pluginVisibleRows(plugin, m.pluginQuery)
	columns := pluginTableDefinitions(plugin, rows)
	remaining := contentHeight - len(lines)
	if remaining <= 0 {
		return lines
	}
	if len(columns) == 0 {
		if remaining > 0 {
			message := "  This plugin does not publish table data."
			if len(plugin.Cards) == 0 && len(plugin.UI.Actions) == 0 {
				message = "  This plugin does not publish data yet."
			}
			lines = append(lines, singleLine(message, ansiDim, width))
		}
		return lines
	}

	tableTitle := "Table"
	if plugin.UI.Table != nil {
		if title := localizedText(*plugin.UI.Table.Title); title != "" {
			tableTitle = title
		}
	}

	visibleRows := 0
	if remaining >= 3 {
		visibleRows = remaining - 2
	}
	offset := 0
	if visibleRows > 0 && len(rows) > visibleRows {
		offset = m.pluginRowOffset
		if maxOffset := len(rows) - visibleRows; offset > maxOffset {
			offset = maxOffset
		}
		if offset < 0 {
			offset = 0
		}
	}

	titleLine := newLine(width)
	titleLine.add(tableTitle, ansiBold+ansiCyan)
	if len(rows) == 0 {
		titleLine.add("  (0 rows)", ansiDim)
	} else if visibleRows > 0 {
		first := offset + 1
		last := offset + visibleRows
		if last > len(rows) {
			last = len(rows)
		}
		titleLine.add(fmt.Sprintf("  (%d-%d of %d)", first, last, len(rows)), ansiDim)
	} else {
		titleLine.add(fmt.Sprintf("  (%d rows)", len(rows)), ansiDim)
	}
	if m.pluginQuery != "" {
		titleLine.add("  |  Filter: "+m.pluginQuery, ansiCyan)
	}
	if visibleRows > 0 && len(rows) > visibleRows {
		titleLine.add("  |  PgUp/PgDn scroll", ansiDim)
	}
	lines = append(lines, titleLine.String())
	if remaining <= 1 {
		return lines
	}

	widths := pluginColumnWidths(columns, rows, width)
	header := newLine(width)
	header.add("  ", "")
	for index, column := range columns {
		if index > 0 {
			header.add(" ", "")
		}
		label := localizedText(column.Label)
		if label == "" {
			label = column.Key
		}
		header.addFixed(label, widths[index], false, ansiDim+ansiBold)
	}
	lines = append(lines, header.String())
	if remaining <= 2 {
		return lines
	}
	if len(rows) == 0 {
		message := "  No data rows."
		if m.pluginQuery != "" {
			message = "  No rows match the current filter."
		}
		lines = append(lines, singleLine(message, ansiDim, width))
		return lines
	}
	end := offset + visibleRows
	if end > len(rows) {
		end = len(rows)
	}
	for rowIndex := offset; rowIndex < end && len(lines) < contentHeight; rowIndex++ {
		row := rows[rowIndex]
		line := newLine(width)
		line.add("  ", "")
		for columnIndex, column := range columns {
			if columnIndex > 0 {
				line.add(" ", "")
			}
			line.addFixed(pluginCell(row, column.Key), widths[columnIndex], false, "")
		}
		lines = append(lines, line.String())
	}
	return lines
}

func renderHelpBody(width int) []string {
	lines := make([]string, 0, 16)
	appendHelp := func(text, style string) {
		lines = append(lines, singleLine(text, style, width))
	}
	appendHelp("Keyboard shortcuts", ansiBold+ansiCyan)
	appendHelp("", "")
	appendHelp("1, 2, 3, 4, Tab, Shift+Tab    Switch between Processes, Alerts, Active Defense, Plugins", "")
	appendHelp("Up / Down                     Move selection or switch plugin", "")
	appendHelp("PgUp / PgDn, Home / End       Page through lists or scroll plugin table rows", "")
	appendHelp("/                             Filter Processes, Alerts or Plugins (Enter apply, Esc clear)", "")
	appendHelp("r                             Refresh history, events, plugins, whitelist and capabilities", "")
	appendHelp("?                             Show or close this help", "")
	appendHelp("q, Ctrl+C                     Quit Sentinel CLI", "")
	appendHelp("", "")
	appendHelp("Processes:   K terminate, S suspend, U resume, X quarantine", ansiBold)
	appendHelp("Active Defense:  A allow execution, D deny execution, W whitelist, K terminate", ansiBold)
	appendHelp("Plugins:     Up/Down selects a plugin, [ ] or Left/Right selects an action, Enter runs it", ansiBold)
	appendHelp("             Actions with a confirmation prompt require Enter again", ansiDim)
	appendHelp("", "")
	appendHelp("All text from processes, alerts and plugins is sanitized before it is drawn.", ansiDim)
	return lines
}
