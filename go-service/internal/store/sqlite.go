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
	"supheli-aktivite-araci/go-service/internal/contract"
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
	WindowStart             time.Time   `json:"window_start"`
	WindowEnd               time.Time   `json:"window_end"`
	PID                     uint32      `json:"pid"`
	AppName                 string      `json:"app_name"`
	BytesSent               json.Number `json:"bytes_sent"`
	BytesRecv               json.Number `json:"bytes_recv"`
	AvgCPUPercent           float64     `json:"avg_cpu_percent"`
	AvgRAMMB                float64     `json:"avg_ram_mb"`
	AvgDiskReadBytesPerSec  float64     `json:"avg_disk_read_bytes_per_sec"`
	AvgDiskWriteBytesPerSec float64     `json:"avg_disk_write_bytes_per_sec"`
	AvgSystemDiskPercent    float64     `json:"avg_system_disk_percent"`
	AvgCPUTemperatureC      *float64    `json:"avg_cpu_temperature_c"`
	RemoteIPs               []string    `json:"remote_ips"`
	SampleCount             int64       `json:"sample_count"`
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

type SecurityEventRecord struct {
	ID          int64           `json:"id"`
	EventType   string          `json:"event_type"`
	OccurredAt  time.Time       `json:"occurred_at"`
	ReceivedAt  time.Time       `json:"received_at"`
	PID         uint32          `json:"pid"`
	ProcessName string          `json:"process_name"`
	ApprovalID  string          `json:"approval_id"`
	ActionTaken string          `json:"action_taken"`
	Severity    string          `json:"severity"`
	Title       string          `json:"title"`
	Message     string          `json:"message"`
	Event       json.RawMessage `json:"event"`
}

type SecurityEventFilter struct {
	Limit      int
	EventType  string
	ApprovalID string
}

type WhitelistEntry struct {
	SHA256      string    `json:"sha256"`
	ProcessName string    `json:"process_name"`
	ProcessPath string    `json:"process_path"`
	ApprovedAt  time.Time `json:"approved_at"`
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
	events, err := tx.ExecContext(ctx, `DELETE FROM security_events WHERE occurred_at < ?`, alertCutoff)
	if err != nil {
		return 0, fmt.Errorf("prune expired security events: %w", err)
	}
	summaryCount, err := summaries.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("count pruned summaries: %w", err)
	}
	alertCount, err := alerts.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("count pruned alerts: %w", err)
	}
	eventCount, err := events.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("count pruned security events: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit history retention transaction: %w", err)
	}
	return summaryCount + alertCount + eventCount, nil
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
			avg_disk_read_bytes_per_sec REAL NOT NULL DEFAULT 0,
			avg_disk_write_bytes_per_sec REAL NOT NULL DEFAULT 0,
			avg_system_disk_percent REAL NOT NULL DEFAULT 0,
			avg_cpu_temperature_c REAL,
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
		`CREATE TABLE IF NOT EXISTS security_events (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			occurred_at INTEGER NOT NULL,
			received_at INTEGER NOT NULL,
			event_type TEXT NOT NULL,
			pid INTEGER NOT NULL,
			process_name TEXT NOT NULL,
			approval_id TEXT NOT NULL,
			action_taken TEXT NOT NULL,
			severity TEXT NOT NULL,
			title TEXT NOT NULL,
			message TEXT NOT NULL,
			payload_json TEXT NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS security_events_time
			ON security_events(occurred_at DESC, id DESC)`,
		`CREATE INDEX IF NOT EXISTS security_events_type_time
			ON security_events(event_type, occurred_at DESC)`,
		`CREATE INDEX IF NOT EXISTS security_events_approval
			ON security_events(approval_id)`,
		`CREATE TABLE IF NOT EXISTS execution_whitelist (
			sha256 TEXT PRIMARY KEY,
			process_name TEXT NOT NULL,
			process_path TEXT NOT NULL,
			approved_at INTEGER NOT NULL
		)`,
	}
	for _, statement := range statements {
		if _, err := s.db.ExecContext(ctx, statement); err != nil {
			return fmt.Errorf("initialize SQLite schema: %w", err)
		}
	}
	summaryColumns := []struct {
		name       string
		definition string
	}{
		{name: "avg_disk_read_bytes_per_sec", definition: "REAL NOT NULL DEFAULT 0"},
		{name: "avg_disk_write_bytes_per_sec", definition: "REAL NOT NULL DEFAULT 0"},
		{name: "avg_system_disk_percent", definition: "REAL NOT NULL DEFAULT 0"},
		{name: "avg_cpu_temperature_c", definition: "REAL"},
	}
	for _, column := range summaryColumns {
		if err := s.ensureColumn(ctx, "summaries", column.name, column.definition); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) ensureColumn(ctx context.Context, table, column, definition string) error {
	rows, err := s.db.QueryContext(ctx, "PRAGMA table_info("+table+")")
	if err != nil {
		return fmt.Errorf("inspect %s columns: %w", table, err)
	}
	found := false
	for rows.Next() {
		var id, notNull, primaryKey int
		var name, columnType string
		var defaultValue sql.NullString
		if err := rows.Scan(&id, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
			rows.Close()
			return fmt.Errorf("scan %s column: %w", table, err)
		}
		if name == column {
			found = true
			break
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return fmt.Errorf("iterate %s columns: %w", table, err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close %s column inspection: %w", table, err)
	}
	if found {
		return nil
	}
	if _, err := s.db.ExecContext(ctx,
		"ALTER TABLE "+table+" ADD COLUMN "+column+" "+definition); err != nil {
		return fmt.Errorf("add %s.%s column: %w", table, column, err)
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
		avg_ram_mb, avg_disk_read_bytes_per_sec, avg_disk_write_bytes_per_sec,
		avg_system_disk_percent, avg_cpu_temperature_c, remote_ips_json, sample_count
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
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
			summary.AvgDiskReadBytesPerSec,
			summary.AvgDiskWriteBytesPerSec,
			summary.AvgSystemDiskPercent,
			summary.AvgCPUTemperatureC,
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
		avg_cpu_percent, avg_ram_mb, avg_disk_read_bytes_per_sec,
		avg_disk_write_bytes_per_sec, avg_system_disk_percent,
		avg_cpu_temperature_c, remote_ips_json, sample_count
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
		var cpu, ram, diskRead, diskWrite, systemDisk float64
		var cpuTemperature sql.NullFloat64
		var sampleCount int64
		if err := rows.Scan(&windowStart, &pid, &appName, &bytesSent, &bytesRecv,
			&cpu, &ram, &diskRead, &diskWrite, &systemDisk, &cpuTemperature,
			&ipsJSON, &sampleCount); err != nil {
			return nil, fmt.Errorf("scan summary: %w", err)
		}
		var cpuTemperatureValue *float64
		if cpuTemperature.Valid {
			value := cpuTemperature.Float64
			cpuTemperatureValue = &value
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
			WindowStart:             time.Unix(windowStart, 0).UTC(),
			WindowEnd:               time.Unix(windowStart, 0).UTC().Add(time.Minute),
			PID:                     uint32(pid),
			AppName:                 appName,
			BytesSent:               json.Number(bytesSent),
			BytesRecv:               json.Number(bytesRecv),
			AvgCPUPercent:           cpu,
			AvgRAMMB:                ram,
			AvgDiskReadBytesPerSec:  diskRead,
			AvgDiskWriteBytesPerSec: diskWrite,
			AvgSystemDiskPercent:    systemDisk,
			AvgCPUTemperatureC:      cpuTemperatureValue,
			RemoteIPs:               ips,
			SampleCount:             sampleCount,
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

func (s *Store) SaveSecurityEvent(ctx context.Context, event contract.SecurityEvent,
	occurredAt, receivedAt time.Time, severity, title, message string) (SecurityEventRecord, error) {
	eventType, pid, processName, approvalID, actionTaken, err := securityEventMetadata(event)
	if err != nil {
		return SecurityEventRecord{}, err
	}
	payload, err := json.Marshal(event)
	if err != nil {
		return SecurityEventRecord{}, fmt.Errorf("encode security event: %w", err)
	}
	occurredAt = occurredAt.UTC()
	receivedAt = receivedAt.UTC()
	result, err := s.db.ExecContext(ctx, `INSERT INTO security_events (
		occurred_at, received_at, event_type, pid, process_name, approval_id,
		action_taken, severity, title, message, payload_json
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		occurredAt.UnixMicro(), receivedAt.UnixMicro(), eventType, pid, processName,
		approvalID, actionTaken, severity, title, message, string(payload))
	if err != nil {
		return SecurityEventRecord{}, fmt.Errorf("insert security event: %w", err)
	}
	id, err := result.LastInsertId()
	if err != nil {
		return SecurityEventRecord{}, fmt.Errorf("read security event id: %w", err)
	}
	return SecurityEventRecord{
		ID:          id,
		EventType:   eventType,
		OccurredAt:  occurredAt,
		ReceivedAt:  receivedAt,
		PID:         pid,
		ProcessName: processName,
		ApprovalID:  approvalID,
		ActionTaken: actionTaken,
		Severity:    severity,
		Title:       title,
		Message:     message,
		Event:       payload,
	}, nil
}

func securityEventMetadata(event contract.SecurityEvent) (
	string, uint32, string, string, string, error) {
	switch typed := event.(type) {
	case contract.BlockedNetworkEvent:
		return typed.EventType, typed.PID, typed.ProcessName, "", typed.ActionTaken, nil
	case contract.RansomwareSuspendedEvent:
		return typed.EventType, typed.PID, typed.ProcessName, "", typed.ActionTaken, nil
	case contract.ZeroTrustExecutionEvent:
		return typed.EventType, typed.PID, typed.ProcessName, typed.ApprovalID, typed.ActionTaken, nil
	case contract.ZeroTrustDecisionEvent:
		return typed.EventType, typed.PID, typed.ProcessName, typed.ApprovalID, typed.ActionTaken, nil
	default:
		return "", 0, "", "", "", errors.New("unsupported security event type")
	}
}

func (s *Store) ListSecurityEvents(ctx context.Context, filter SecurityEventFilter) ([]SecurityEventRecord, error) {
	if filter.Limit < 1 || filter.Limit > 1000 {
		return nil, errors.New("security event limit must be between 1 and 1000")
	}
	query := `SELECT id, occurred_at, received_at, event_type, pid, process_name,
		approval_id, action_taken, severity, title, message, payload_json
		FROM security_events WHERE 1=1`
	var args []any
	if filter.EventType != "" {
		query += " AND event_type = ?"
		args = append(args, filter.EventType)
	}
	if filter.ApprovalID != "" {
		query += " AND approval_id = ?"
		args = append(args, filter.ApprovalID)
	}
	query += " ORDER BY occurred_at DESC, id DESC LIMIT ?"
	args = append(args, filter.Limit)

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("query security events: %w", err)
	}
	defer rows.Close()

	result := make([]SecurityEventRecord, 0)
	for rows.Next() {
		record, err := scanSecurityEvent(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, record)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate security events: %w", err)
	}
	return result, nil
}

func (s *Store) SecurityEventByApprovalID(ctx context.Context,
	approvalID string) (SecurityEventRecord, bool, error) {
	if strings.TrimSpace(approvalID) == "" {
		return SecurityEventRecord{}, false, errors.New("approval id is empty")
	}
	row := s.db.QueryRowContext(ctx, `SELECT id, occurred_at, received_at, event_type,
		pid, process_name, approval_id, action_taken, severity, title, message, payload_json
		FROM security_events
		WHERE event_type = ? AND approval_id = ?
		ORDER BY occurred_at DESC, id DESC LIMIT 1`,
		contract.EventTypeZeroTrustExecution, approvalID)
	record, err := scanSecurityEvent(row)
	if errors.Is(err, sql.ErrNoRows) {
		return SecurityEventRecord{}, false, nil
	}
	if err != nil {
		return SecurityEventRecord{}, false, err
	}
	return record, true, nil
}

type securityEventScanner interface {
	Scan(dest ...any) error
}

func scanSecurityEvent(scanner securityEventScanner) (SecurityEventRecord, error) {
	var id, occurredAt, receivedAt, pid int64
	var eventType, processName, approvalID, actionTaken, severity, title, message, payload string
	if err := scanner.Scan(&id, &occurredAt, &receivedAt, &eventType, &pid,
		&processName, &approvalID, &actionTaken, &severity, &title, &message, &payload); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return SecurityEventRecord{}, err
		}
		return SecurityEventRecord{}, fmt.Errorf("scan security event: %w", err)
	}
	if pid < 0 || pid > math.MaxUint32 {
		return SecurityEventRecord{}, errors.New("stored security event PID is out of range")
	}
	if !json.Valid([]byte(payload)) {
		return SecurityEventRecord{}, errors.New("stored security event payload is invalid JSON")
	}
	return SecurityEventRecord{
		ID:          id,
		EventType:   eventType,
		OccurredAt:  time.UnixMicro(occurredAt).UTC(),
		ReceivedAt:  time.UnixMicro(receivedAt).UTC(),
		PID:         uint32(pid),
		ProcessName: processName,
		ApprovalID:  approvalID,
		ActionTaken: actionTaken,
		Severity:    severity,
		Title:       title,
		Message:     message,
		Event:       json.RawMessage([]byte(payload)),
	}, nil
}

func (s *Store) AddWhitelistedHash(ctx context.Context, hash, processName, processPath string,
	approvedAt time.Time) (WhitelistEntry, error) {
	normalized, ok := normalizeSHA256(hash)
	if !ok {
		return WhitelistEntry{}, errors.New("whitelist hash must be a 64-character lowercase SHA-256 hex string")
	}
	processName = strings.TrimSpace(processName)
	if processName == "" {
		return WhitelistEntry{}, errors.New("whitelist process name cannot be empty")
	}
	if approvedAt.IsZero() {
		approvedAt = time.Now()
	}
	approvedAt = approvedAt.UTC()
	_, err := s.db.ExecContext(ctx, `INSERT INTO execution_whitelist (
		sha256, process_name, process_path, approved_at
	) VALUES (?, ?, ?, ?)
	ON CONFLICT(sha256) DO UPDATE SET
		process_name = excluded.process_name,
		process_path = excluded.process_path,
		approved_at = excluded.approved_at`,
		normalized, processName, processPath, approvedAt.UnixMicro())
	if err != nil {
		return WhitelistEntry{}, fmt.Errorf("save whitelisted hash: %w", err)
	}
	return WhitelistEntry{
		SHA256:      normalized,
		ProcessName: processName,
		ProcessPath: processPath,
		ApprovedAt:  approvedAt,
	}, nil
}

func (s *Store) IsHashWhitelisted(ctx context.Context, hash string) (bool, error) {
	normalized, ok := normalizeSHA256(hash)
	if !ok {
		return false, nil
	}
	var exists int
	if err := s.db.QueryRowContext(ctx,
		`SELECT EXISTS(SELECT 1 FROM execution_whitelist WHERE sha256 = ?)`, normalized).
		Scan(&exists); err != nil {
		return false, fmt.Errorf("query whitelisted hash: %w", err)
	}
	return exists != 0, nil
}

func (s *Store) ListWhitelistedHashes(ctx context.Context) ([]WhitelistEntry, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT sha256, process_name, process_path, approved_at
		FROM execution_whitelist ORDER BY sha256 ASC`)
	if err != nil {
		return nil, fmt.Errorf("query whitelist: %w", err)
	}
	defer rows.Close()

	result := make([]WhitelistEntry, 0)
	for rows.Next() {
		var hash, processName, processPath string
		var approvedAt int64
		if err := rows.Scan(&hash, &processName, &processPath, &approvedAt); err != nil {
			return nil, fmt.Errorf("scan whitelist entry: %w", err)
		}
		result = append(result, WhitelistEntry{
			SHA256:      hash,
			ProcessName: processName,
			ProcessPath: processPath,
			ApprovedAt:  time.UnixMicro(approvedAt).UTC(),
		})
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate whitelist: %w", err)
	}
	return result, nil
}

func (s *Store) DeleteWhitelistedHash(ctx context.Context, hash string) (bool, error) {
	normalized, ok := normalizeSHA256(hash)
	if !ok {
		return false, errors.New("whitelist hash must be a 64-character lowercase SHA-256 hex string")
	}
	result, err := s.db.ExecContext(ctx, `DELETE FROM execution_whitelist WHERE sha256 = ?`, normalized)
	if err != nil {
		return false, fmt.Errorf("delete whitelisted hash: %w", err)
	}
	removed, err := result.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("count deleted whitelist entries: %w", err)
	}
	return removed > 0, nil
}

func normalizeSHA256(value string) (string, bool) {
	normalized := strings.ToLower(strings.TrimSpace(value))
	if len(normalized) != 64 {
		return "", false
	}
	for _, r := range normalized {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return "", false
		}
	}
	return normalized, true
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
