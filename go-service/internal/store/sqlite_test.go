package store

import (
	"context"
	"database/sql"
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
	temperature := 55.5
	summaries := []aggregator.Summary{{
		WindowStart:             windowStart,
		WindowEnd:               windowStart.Add(time.Minute),
		PID:                     42,
		AppName:                 "app.exe",
		BytesSent:               json.Number("18446744073709551616"),
		BytesRecv:               json.Number("200"),
		AvgCPUPercent:           12.5,
		AvgRAMMB:                64,
		AvgDiskReadBytesPerSec:  2048,
		AvgDiskWriteBytesPerSec: 1024,
		AvgSystemDiskPercent:    47.5,
		AvgCPUTemperatureC:      &temperature,
		RemoteIPs:               []string{"8.8.8.8"},
		SampleCount:             60,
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
	stored := history.Summaries[0]
	if stored.AvgDiskReadBytesPerSec != 2048 || stored.AvgDiskWriteBytesPerSec != 1024 ||
		stored.AvgSystemDiskPercent != 47.5 || stored.AvgCPUTemperatureC == nil ||
		*stored.AvgCPUTemperatureC != 55.5 {
		t.Fatalf("disk or temperature values were not persisted: %+v", stored)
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

func TestOpenMigratesLegacySummaryColumns(t *testing.T) {
	path := filepath.Join(t.TempDir(), "monitor.db")
	legacy, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = legacy.Exec(`CREATE TABLE summaries (
		window_start INTEGER NOT NULL,
		pid INTEGER NOT NULL,
		app_name TEXT NOT NULL,
		bytes_sent TEXT NOT NULL,
		bytes_recv TEXT NOT NULL,
		avg_cpu_percent REAL NOT NULL,
		avg_ram_mb REAL NOT NULL,
		remote_ips_json TEXT NOT NULL,
		sample_count INTEGER NOT NULL,
		PRIMARY KEY (window_start, pid, app_name)
	)`)
	if err != nil {
		t.Fatal(err)
	}
	legacyWindow := time.Date(2026, 12, 7, 9, 0, 0, 0, time.UTC).Unix()
	if _, err := legacy.Exec(`INSERT INTO summaries
		(window_start, pid, app_name, bytes_sent, bytes_recv, avg_cpu_percent, avg_ram_mb, remote_ips_json, sample_count)
		VALUES (?, 7, 'legacy.exe', '10', '20', 5, 30, '[]', 1)`, legacyWindow); err != nil {
		t.Fatal(err)
	}
	if err := legacy.Close(); err != nil {
		t.Fatal(err)
	}

	database, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	history, err := database.History(context.Background(), HistoryFilter{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(history.Summaries) != 1 {
		t.Fatalf("migrated history has %d summaries, want 1", len(history.Summaries))
	}
	legacyRecord := history.Summaries[0]
	if legacyRecord.AppName != "legacy.exe" || legacyRecord.AvgDiskReadBytesPerSec != 0 ||
		legacyRecord.AvgDiskWriteBytesPerSec != 0 || legacyRecord.AvgSystemDiskPercent != 0 ||
		legacyRecord.AvgCPUTemperatureC != nil {
		t.Fatalf("unexpected migrated legacy record: %+v", legacyRecord)
	}

	window := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	temperature := 41.25
	if err := database.SaveSummaries(context.Background(), []aggregator.Summary{{
		WindowStart:             window,
		WindowEnd:               window.Add(time.Minute),
		PID:                     8,
		AppName:                 "current.exe",
		BytesSent:               json.Number("1"),
		BytesRecv:               json.Number("2"),
		AvgCPUPercent:           3,
		AvgRAMMB:                4,
		AvgDiskReadBytesPerSec:  1500,
		AvgDiskWriteBytesPerSec: 2500,
		AvgSystemDiskPercent:    66.5,
		AvgCPUTemperatureC:      &temperature,
		RemoteIPs:               []string{},
		SampleCount:             1,
	}}); err != nil {
		t.Fatal(err)
	}
	history, err = database.History(context.Background(), HistoryFilter{AppName: "current.exe", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(history.Summaries) != 1 {
		t.Fatalf("current history has %d summaries, want 1", len(history.Summaries))
	}
	current := history.Summaries[0]
	if current.AvgDiskReadBytesPerSec != 1500 || current.AvgDiskWriteBytesPerSec != 2500 ||
		current.AvgSystemDiskPercent != 66.5 || current.AvgCPUTemperatureC == nil ||
		*current.AvgCPUTemperatureC != 41.25 {
		t.Fatalf("unexpected current record: %+v", current)
	}
}
