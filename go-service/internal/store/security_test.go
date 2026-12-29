package store

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"supheli-aktivite-araci/go-service/internal/contract"
)

func TestSecurityEventsPersistFilterAndPrune(t *testing.T) {
	database, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	ctx := context.Background()
	occurred := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	received := occurred.Add(time.Second)
	execution := contract.ZeroTrustExecutionEvent{
		EventType:       contract.EventTypeZeroTrustExecution,
		Timestamp:       occurred.Format(time.RFC3339),
		ApprovalID:      "zt-1",
		PID:             321,
		ProcessName:     "dropper.exe",
		ProcessPath:     `C:\Users\User\AppData\Local\Temp\dropper.exe`,
		ParentPID:       10,
		ParentName:      "winword.exe",
		SHA256:          "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		SignatureStatus: "UNSIGNED",
		HighRiskPath:    true,
		PEAnomalies:     []string{},
		Reason:          "unsigned binary in high-risk path",
		ActionTaken:     contract.ActionTakenSuspendedPending,
	}
	record, err := database.SaveSecurityEvent(ctx, execution, occurred, received,
		"high", "Suspicious process suspended", "dropper.exe was suspended")
	if err != nil {
		t.Fatal(err)
	}
	if record.ID <= 0 || record.EventType != contract.EventTypeZeroTrustExecution ||
		record.PID != 321 || record.ApprovalID != "zt-1" {
		t.Fatalf("unexpected saved record: %+v", record)
	}

	execution.ApprovalID = "zt-2"
	execution.PID = 322
	execution.SHA256 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	if _, err := database.SaveSecurityEvent(ctx, execution, occurred.Add(time.Minute),
		received.Add(time.Minute), "high", "Suspicious process suspended", "second event"); err != nil {
		t.Fatal(err)
	}

	events, err := database.ListSecurityEvents(ctx, SecurityEventFilter{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 || events[0].ApprovalID != "zt-2" || events[1].ApprovalID != "zt-1" {
		t.Fatalf("unexpected event ordering: %+v", events)
	}
	if !json.Valid(events[0].Event) {
		t.Fatalf("stored event payload is invalid JSON: %s", events[0].Event)
	}
	onlyExecution, err := database.ListSecurityEvents(ctx,
		SecurityEventFilter{Limit: 10, EventType: contract.EventTypeZeroTrustExecution})
	if err != nil || len(onlyExecution) != 2 {
		t.Fatalf("filtered events = %+v, err = %v", onlyExecution, err)
	}
	found, ok, err := database.SecurityEventByApprovalID(ctx, "zt-1")
	if err != nil || !ok || found.PID != 321 {
		t.Fatalf("approval lookup = %+v, ok=%v, err=%v", found, ok, err)
	}
	if _, ok, err := database.SecurityEventByApprovalID(ctx, "missing"); err != nil || ok {
		t.Fatalf("missing approval lookup ok=%v err=%v", ok, err)
	}

	removed, err := database.PruneHistory(ctx, occurred.Add(2*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if removed != 2 {
		t.Fatalf("pruned %d events, want 2", removed)
	}
	remaining, err := database.ListSecurityEvents(ctx, SecurityEventFilter{Limit: 10})
	if err != nil || len(remaining) != 0 {
		t.Fatalf("events after prune = %+v, err = %v", remaining, err)
	}
}

func TestExecutionWhitelistLifecycle(t *testing.T) {
	database, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	ctx := context.Background()
	hash := "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"

	if _, err := database.AddWhitelistedHash(ctx, "not-a-hash", "app.exe", `C:\app.exe`, time.Now()); err == nil {
		t.Fatal("expected invalid hash to be rejected")
	}
	approvedAt := time.Date(2026, 12, 7, 11, 0, 0, 0, time.UTC)
	entry, err := database.AddWhitelistedHash(ctx, strings.ToUpper(hash), "app.exe", `C:\app.exe`, approvedAt)
	if err != nil {
		t.Fatal(err)
	}
	if entry.SHA256 != hash || entry.ProcessName != "app.exe" || !entry.ApprovedAt.Equal(approvedAt) {
		t.Fatalf("unexpected whitelist entry: %+v", entry)
	}
	whitelisted, err := database.IsHashWhitelisted(ctx, hash)
	if err != nil || !whitelisted {
		t.Fatalf("expected whitelisted hash, got %v err=%v", whitelisted, err)
	}

	updatedAt := approvedAt.Add(time.Hour)
	if _, err := database.AddWhitelistedHash(ctx, hash, "renamed.exe", `C:\renamed.exe`, updatedAt); err != nil {
		t.Fatal(err)
	}
	entries, err := database.ListWhitelistedHashes(ctx)
	if err != nil || len(entries) != 1 || entries[0].ProcessName != "renamed.exe" ||
		!entries[0].ApprovedAt.Equal(updatedAt) {
		t.Fatalf("unexpected whitelist entries: %+v err=%v", entries, err)
	}

	removed, err := database.DeleteWhitelistedHash(ctx, hash)
	if err != nil || !removed {
		t.Fatalf("delete removed=%v err=%v", removed, err)
	}
	whitelisted, err = database.IsHashWhitelisted(ctx, hash)
	if err != nil || whitelisted {
		t.Fatalf("hash should have been removed, got %v err=%v", whitelisted, err)
	}
}
