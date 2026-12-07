package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"supheli-aktivite-araci/go-service/internal/aggregator"
	"supheli-aktivite-araci/go-service/internal/analyzer"
)

type Store struct {
	db *sql.DB
}

type HistoryFilter struct {
	PID     *uint32
	AppName string
	From    *time.Time
	To      *time.Time
	Limit   int
}

type SummaryRecord struct {
	WindowStart   time.Time   `json:"window_start"`
	WindowEnd     time.Time   `json:"window_end"`
	PID           uint32      `json:"pid"`
	AppName       string      `json:"app_name"`
	BytesSent     json.Number `json:"bytes_sent"`
	BytesRecv     json.Number `json:"bytes_recv"`
	AvgCPUPercent float64     `json:"avg_cpu_percent"`
	AvgRAMMB      float64     `json:"avg_ram_mb"`
	RemoteIPs     []string    `json:"remote_ips"`
	SampleCount   int64       `json:"sample_count"`
}

type AlertRecord struct {
	CreatedAt time.Time `json:"created_at"`
	PID       uint32    `json:"pid"`
	AppName   string    `json:"app_name"`
	Severity  string    `json:"severity"`
	Rule      string    `json:"rule"`
	Title     string    `json:"title"`
	Message   string    `json:"message"`
	RemoteIPs []string  `json:"remote_ips"`
}

type History struct {
	Summaries []SummaryRecord `json:"summaries"`
	Alerts    []AlertRecord   `json:"alerts"`
}

func Open(path string) (*Store, error) {
	if path == "" {
		return nil, errors.New("database path is empty")
	}
	if path != ":memory:" && !strings.HasPrefix(path, "file:") {
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			return nil, fmt.Errorf("create database directory: %w", err)
		}
	}

	dsn := path
	if path == ":memory:" {
		dsn = "file:monitor-memory?mode=memory&cache=shared"
	} else if !strings.HasPrefix(path, "file:") {
		absolutePath, err := filepath.Abs(path)
		if err != nil {
			return nil, fmt.Errorf("resolve database path: %w", err)
		}
		dsn = absolutePath
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open SQLite database: %w", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	store := &Store{db: db}
	if err := store.initialize(context.Background()); err != nil {
		db.Close()
		return nil, err
	}
	return store, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) PruneHistory(ctx context.Context, cutoff time.Time) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("begin history retention transaction: %w", err)
	}
	defer tx.Rollback()

	cutoff = cutoff.UTC()
	summaryCutoff := cutoff.Unix()
	if cutoff.Nanosecond() != 0 {
		summaryCutoff++
	}
	alertCutoff := cutoff.UnixMicro()
	if cutoff.Nanosecond()%1000 != 0 {
		alertCutoff++
	}
	summaries, err := tx.ExecContext(ctx, `DELETE FROM summaries WHERE window_start < ?`, summaryCutoff)
	if err != nil {
		return 0, fmt.Errorf("prune expired summaries: %w", err)
	}
	alerts, err := tx.ExecContext(ctx, `DELETE FROM alerts WHERE created_at < ?`, alertCutoff)
	if err != nil {
		return 0, fmt.Errorf("prune expired alerts: %w", err)
	}
	summaryCount, err := summaries.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("count pruned summaries: %w", err)
	}
	alertCount, err := alerts.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("count pruned alerts: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit history retention transaction: %w", err)
	}
	return summaryCount + alertCount, nil
}

func (s *Store) Compact(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, `VACUUM`); err != nil {
		return fmt.Errorf("vacuum SQLite database: %w", err)
	}
	var busy, logFrames, checkpointedFrames int
	if err := s.db.QueryRowContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`).
		Scan(&busy, &logFrames, &checkpointedFrames); err != nil {
		return fmt.Errorf("truncate SQLite write-ahead log: %w", err)
	}
	if busy != 0 {
		return fmt.Errorf("truncate SQLite write-ahead log: checkpoint is busy (%d of %d frames checkpointed)",
			checkpointedFrames, logFrames)
	}
	return nil
}

func (s *Store) initialize(ctx context.Context) error {
	statements := []string{
		`PRAGMA journal_mode = WAL`,
		`PRAGMA synchronous = NORMAL`,
		`PRAGMA busy_timeout = 5000`,
		`CREATE TABLE IF NOT EXISTS summaries (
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
		)`,
		`CREATE INDEX IF NOT EXISTS summaries_app_time
			ON summaries(app_name, window_start DESC)`,
		`CREATE TABLE IF NOT EXISTS alerts (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			created_at INTEGER NOT NULL,
			pid INTEGER NOT NULL,
			app_name TEXT NOT NULL,
			severity TEXT NOT NULL,
			rule TEXT NOT NULL,
			title TEXT NOT NULL,
			message TEXT NOT NULL,
			remote_ips_json TEXT NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS alerts_app_time
			ON alerts(app_name, created_at DESC)`,
	}
	for _, statement := range statements {
		if _, err := s.db.ExecContext(ctx, statement); err != nil {
			return fmt.Errorf("initialize SQLite schema: %w", err)
		}
	}
	return nil
}

func (s *Store) SaveSummaries(ctx context.Context, summaries []aggregator.Summary) error {
	if len(summaries) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin summary transaction: %w", err)
	}
	defer tx.Rollback()

	statement, err := tx.PrepareContext(ctx, `INSERT INTO summaries (
		window_start, pid, app_name, bytes_sent, bytes_recv, avg_cpu_percent,
		avg_ram_mb, remote_ips_json, sample_count
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return fmt.Errorf("prepare summary insert: %w", err)
	}
	defer statement.Close()

	for _, summary := range summaries {
		remoteIPs, err := json.Marshal(summary.RemoteIPs)
		if err != nil {
			return fmt.Errorf("encode summary IPs: %w", err)
		}
		if _, err := statement.ExecContext(
			ctx,
			summary.WindowStart.UTC().Unix(),
			summary.PID,
			summary.AppName,
			summary.BytesSent.String(),
			summary.BytesRecv.String(),
			summary.AvgCPUPercent,
			summary.AvgRAMMB,
			string(remoteIPs),
			summary.SampleCount,
		); err != nil {
			return fmt.Errorf("insert summary: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit summary transaction: %w", err)
	}
	return nil
}

func (s *Store) SaveAlert(ctx context.Context, alert analyzer.Alert) error {
	remoteIPs, err := json.Marshal(alert.RemoteIPs)
	if err != nil {
		return fmt.Errorf("encode alert IPs: %w", err)
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO alerts (
		created_at, pid, app_name, severity, rule, title, message, remote_ips_json
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		alert.CreatedAt.UTC().UnixMicro(), alert.PID, alert.AppName,
		alert.Severity, alert.Rule, alert.Title, alert.Message, string(remoteIPs))
	if err != nil {
		return fmt.Errorf("insert security alert: %w", err)
	}
	return nil
}

func (s *Store) History(ctx context.Context, filter HistoryFilter) (History, error) {
	if filter.Limit < 1 || filter.Limit > 1000 {
		return History{}, errors.New("history limit must be between 1 and 1000")
	}

	summaryQuery, summaryArgs := buildSummaryQuery(filter)
	summaries, err := s.querySummaries(ctx, summaryQuery, summaryArgs...)
	if err != nil {
		return History{}, err
	}
	alertQuery, alertArgs := buildAlertQuery(filter)
	alerts, err := s.queryAlerts(ctx, alertQuery, alertArgs...)
	if err != nil {
		return History{}, err
	}
	return History{Summaries: summaries, Alerts: alerts}, nil
}

func buildSummaryQuery(filter HistoryFilter) (string, []any) {
	query := `SELECT window_start, pid, app_name, bytes_sent, bytes_recv,
		avg_cpu_percent, avg_ram_mb, remote_ips_json, sample_count
		FROM summaries WHERE 1=1`
	var args []any
	if filter.PID != nil {
		query += " AND pid = ?"
		args = append(args, *filter.PID)
	}
	if filter.AppName != "" {
		query += " AND app_name = ?"
		args = append(args, filter.AppName)
	}
	if filter.From != nil {
		query += " AND window_start >= ?"
		args = append(args, filter.From.UTC().Unix())
	}
	if filter.To != nil {
		query += " AND window_start <= ?"
		args = append(args, filter.To.UTC().Unix())
	}
	query += " ORDER BY window_start DESC, pid ASC LIMIT ?"
	args = append(args, filter.Limit)
	return query, args
}

func buildAlertQuery(filter HistoryFilter) (string, []any) {
	query := `SELECT created_at, pid, app_name, severity, rule, title, message, remote_ips_json
		FROM alerts WHERE 1=1`
	var args []any
	if filter.PID != nil {
		query += " AND pid = ?"
		args = append(args, *filter.PID)
	}
	if filter.AppName != "" {
		query += " AND app_name = ?"
		args = append(args, filter.AppName)
	}
	if filter.From != nil {
		query += " AND created_at >= ?"
		args = append(args, filter.From.UTC().UnixMicro())
	}
	if filter.To != nil {
		query += " AND created_at <= ?"
		args = append(args, filter.To.UTC().UnixMicro())
	}
	query += " ORDER BY created_at DESC, id DESC LIMIT ?"
	args = append(args, filter.Limit)
	return query, args
}

func (s *Store) querySummaries(ctx context.Context, query string, args ...any) ([]SummaryRecord, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("query summaries: %w", err)
	}
	defer rows.Close()

	result := make([]SummaryRecord, 0)
	for rows.Next() {
		var windowStart int64
		var pid int64
		var appName, bytesSent, bytesRecv, ipsJSON string
		var cpu, ram float64
		var sampleCount int64
		if err := rows.Scan(&windowStart, &pid, &appName, &bytesSent, &bytesRecv,
			&cpu, &ram, &ipsJSON, &sampleCount); err != nil {
			return nil, fmt.Errorf("scan summary: %w", err)
		}
		if pid < 0 || pid > math.MaxUint32 {
			return nil, errors.New("stored summary PID is out of range")
		}
		var ips []string
		if err := json.Unmarshal([]byte(ipsJSON), &ips); err != nil {
			return nil, fmt.Errorf("decode summary IPs: %w", err)
		}
		if ips == nil {
			ips = []string{}
		}
		if !validBigInteger(bytesSent) {
			return nil, fmt.Errorf("invalid stored bytes_sent value %q", bytesSent)
		}
		if !validBigInteger(bytesRecv) {
			return nil, fmt.Errorf("invalid stored bytes_recv value %q", bytesRecv)
		}
		result = append(result, SummaryRecord{
			WindowStart:   time.Unix(windowStart, 0).UTC(),
			WindowEnd:     time.Unix(windowStart, 0).UTC().Add(time.Minute),
			PID:           uint32(pid),
			AppName:       appName,
			BytesSent:     json.Number(bytesSent),
			BytesRecv:     json.Number(bytesRecv),
			AvgCPUPercent: cpu,
			AvgRAMMB:      ram,
			RemoteIPs:     ips,
			SampleCount:   sampleCount,
		})
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate summaries: %w", err)
	}
	return result, nil
}

func (s *Store) queryAlerts(ctx context.Context, query string, args ...any) ([]AlertRecord, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("query alerts: %w", err)
	}
	defer rows.Close()

	result := make([]AlertRecord, 0)
	for rows.Next() {
		var createdAt, pid int64
		var appName, severity, rule, title, message, ipsJSON string
		if err := rows.Scan(&createdAt, &pid, &appName, &severity, &rule,
			&title, &message, &ipsJSON); err != nil {
			return nil, fmt.Errorf("scan alert: %w", err)
		}
		if pid < 0 || pid > math.MaxUint32 {
			return nil, errors.New("stored alert PID is out of range")
		}
		var ips []string
		if err := json.Unmarshal([]byte(ipsJSON), &ips); err != nil {
			return nil, fmt.Errorf("decode alert IPs: %w", err)
		}
		if ips == nil {
			ips = []string{}
		}
		result = append(result, AlertRecord{
			CreatedAt: time.UnixMicro(createdAt).UTC(),
			PID:       uint32(pid),
			AppName:   appName,
			Severity:  severity,
			Rule:      rule,
			Title:     title,
			Message:   message,
			RemoteIPs: ips,
		})
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate alerts: %w", err)
	}
	return result, nil
}

func validBigInteger(value string) bool {
	if value == "" {
		return false
	}
	for _, r := range value {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}
