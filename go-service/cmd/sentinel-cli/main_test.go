package main

import (
	"strings"
	"testing"
	"time"
)

func TestParseArgs(t *testing.T) {
	options, err := parseArgs(nil)
	if err != nil {
		t.Fatalf("parseArgs(nil) error: %v", err)
	}
	if options.command != "tui" || options.baseURL != defaultBaseURL || options.limit != 300 {
		t.Fatalf("defaults = %+v", options)
	}

	options, err = parseArgs([]string{"status", "--url", "https://127.0.0.1:9443", "--limit", "50"})
	if err != nil {
		t.Fatalf("parseArgs status error: %v", err)
	}
	if options.command != "status" || options.baseURL != "https://127.0.0.1:9443" || options.limit != 50 {
		t.Fatalf("status options = %+v", options)
	}

	options, err = parseArgs([]string{"--base-url=https://localhost:8443", "alerts", "--limit=5000"})
	if err != nil {
		t.Fatalf("parseArgs alerts error: %v", err)
	}
	if options.command != "alerts" || options.baseURL != "https://localhost:8443" || options.limit != 1000 {
		t.Fatalf("alerts options = %+v", options)
	}

	options, err = parseArgs([]string{"--help"})
	if err != nil || !options.help {
		t.Fatalf("help = %+v err=%v", options, err)
	}
}

func TestParseArgsErrors(t *testing.T) {
	cases := [][]string{
		{"status", "alerts"},
		{"--limit", "0"},
		{"--limit", "abc"},
		{"--url"},
		{"unknown"},
		{"--base-url="},
		{"--url", "localhost:8080"},
		{"--url", "ftp://localhost:8080"},
		{"--url", "https://"},
	}
	for _, args := range cases {
		if _, err := parseArgs(args); err == nil {
			t.Fatalf("parseArgs(%v) expected error", args)
		}
	}
}

func TestSanitizeTextStripsTerminalControls(t *testing.T) {
	input := "evil\x1b[2J\r\nname\tvalue\x7f"
	output := sanitizeText(input)
	if strings.ContainsAny(output, "\x1b\r\n\t\x7f") {
		t.Fatalf("control characters remain: %q", output)
	}
	if !strings.Contains(output, "evil") || !strings.Contains(output, "name") {
		t.Fatalf("text content lost: %q", output)
	}
}

func TestWrapTextStopsAtMaxLines(t *testing.T) {
	lines := wrapText("one two three four five six seven eight nine ten", 12, 2)
	if len(lines) > 2 {
		t.Fatalf("wrapText returned %d lines, want <= 2: %q", len(lines), lines)
	}
	for _, line := range lines {
		if runeLen(line) > 12 {
			t.Fatalf("line exceeds width: %q", line)
		}
	}
	if len(lines) == 2 && !strings.HasSuffix(lines[1], "..") {
		t.Fatalf("expected truncation marker, got %q", lines)
	}
}

func TestFormatHelpers(t *testing.T) {
	if got := formatBytesCompact(1536); got != "1.5KB" {
		t.Fatalf("formatBytesCompact(1536) = %q", got)
	}
	if got := formatPercent(12.345); got != "12.3%" {
		t.Fatalf("formatPercent = %q", got)
	}
	if got := normalizeSeverity("ERROR"); got != "high" {
		t.Fatalf("normalizeSeverity = %q", got)
	}
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	if got := formatAge(now, now.Add(-90*time.Second)); got != "1m ago" {
		t.Fatalf("formatAge = %q", got)
	}
	if got := truncateText("abcdef", 4); got != "ab.." {
		t.Fatalf("truncateText = %q", got)
	}
}
