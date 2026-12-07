package store

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"supheli-aktivite-araci/go-service/internal/aggregator"
	"supheli-aktivite-araci/go-service/internal/analyzer"
)

func TestPersistAndFilterHistory(t *testing.T) {
	database, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	windowStart := time.Date(2026, 12, 7, 10, 4, 0, 0, time.UTC)
	summaries := []aggregator.Summary{{
		WindowStart:   windowStart,
		WindowEnd:     windowStart.Add(time.Minute),
		PID:           42,
		AppName:       "app.exe",
		BytesSent:     json.Number("18446744073709551616"),
		BytesRecv:     json.Number("200"),
		AvgCPUPercent: 12.5,
		AvgRAMMB:      64,
		RemoteIPs:     []string{"8.8.8.8"},
		SampleCount:   60,
	}}
	if err := database.SaveSummaries(context.Background(), summaries); err != nil {
		t.Fatal(err)
	}

	alert := analyzer.Alert{
		CreatedAt: windowStart.Add(30 * time.Second),
		PID:       42,
		AppName:   "app.exe",
		Severity:  "warning",
		Rule:      "high_cpu",
		Title:     "Suspicious activity detected",
		Message:   "CPU threshold exceeded",
		RemoteIPs: []string{},
	}
	if err := database.SaveAlert(context.Background(), alert); err != nil {
		t.Fatal(err)
	}

	from := windowStart.Add(-time.Minute)
	to := windowStart.Add(time.Minute)
	pid := uint32(42)
	history, err := database.History(context.Background(), HistoryFilter{
		PID:     &pid,
		AppName: "app.exe",
		From:    &from,
		To:      &to,
		Limit:   10,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(history.Summaries) != 1 || len(history.Alerts) != 1 {
		t.Fatalf("unexpected history result: %+v", history)
	}
	if history.Summaries[0].BytesSent.String() != "18446744073709551616" {
		t.Fatalf("large byte total lost precision: %s", history.Summaries[0].BytesSent)
	}
	if history.Summaries[0].RemoteIPs[0] != "8.8.8.8" {
		t.Fatalf("unexpected stored IPs: %v", history.Summaries[0].RemoteIPs)
	}
}

func TestHistoryRejectsInvalidLimit(t *testing.T) {
	database, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	if _, err := database.History(context.Background(), HistoryFilter{Limit: 1001}); err == nil {
		t.Fatal("expected invalid history limit error")
	}
}

func TestFileDatabasePersistsBetweenOpens(t *testing.T) {
	path := filepath.Join(t.TempDir(), "monitor.db")
	database, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	var journalMode string
	if err := database.db.QueryRowContext(context.Background(), "PRAGMA journal_mode").Scan(&journalMode); err != nil {
		t.Fatal(err)
	}
	if journalMode != "wal" {
		t.Fatalf("journal mode = %q, want wal", journalMode)
	}
	alert := analyzer.Alert{
		CreatedAt: time.Now().UTC(),
		PID:       5,
		AppName:   "service.exe",
		Severity:  "warning",
		Rule:      "high_cpu",
		Title:     "CPU warning",
		Message:   "CPU limit exceeded",
		RemoteIPs: []string{},
	}
	if err := database.SaveAlert(context.Background(), alert); err != nil {
		t.Fatal(err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}

	database, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	history, err := database.History(context.Background(), HistoryFilter{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(history.Alerts) != 1 || history.Alerts[0].PID != 5 {
		t.Fatalf("alert did not survive database reopen: %+v", history.Alerts)
	}
}

func TestPruneHistoryRemovesExpiredSummariesAndAlertsTogether(t *testing.T) {
	database, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	cutoff := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	summaries := []aggregator.Summary{
		{WindowStart: cutoff.Add(-time.Minute), PID: 1, AppName: "old.exe", BytesSent: json.Number("1"), BytesRecv: json.Number("1"), RemoteIPs: []string{}},
		{WindowStart: cutoff, PID: 2, AppName: "new.exe", BytesSent: json.Number("1"), BytesRecv: json.Number("1"), RemoteIPs: []string{}},
	}
	if err := database.SaveSummaries(context.Background(), summaries); err != nil {
		t.Fatal(err)
	}
	for _, alert := range []analyzer.Alert{
		{CreatedAt: cutoff.Add(-time.Microsecond), PID: 1, AppName: "old.exe", RemoteIPs: []string{}},
		{CreatedAt: cutoff, PID: 2, AppName: "new.exe", RemoteIPs: []string{}},
	} {
		if err := database.SaveAlert(context.Background(), alert); err != nil {
			t.Fatal(err)
		}
	}

	removed, err := database.PruneHistory(context.Background(), cutoff)
	if err != nil {
		t.Fatal(err)
	}
	if removed != 2 {
		t.Fatalf("pruned records = %d, want one summary and one alert", removed)
	}
	history, err := database.History(context.Background(), HistoryFilter{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(history.Summaries) != 1 || history.Summaries[0].AppName != "new.exe" ||
		len(history.Alerts) != 1 || history.Alerts[0].AppName != "new.exe" {
		t.Fatalf("retention removed the wrong rows: %+v", history)
	}
}

func TestCompactDatabase(t *testing.T) {
	database, err := Open(filepath.Join(t.TempDir(), "monitor.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.Compact(context.Background()); err != nil {
		t.Fatalf("compact SQLite database: %v", err)
	}
}
