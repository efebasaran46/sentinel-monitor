package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"unsafe"
)

func TestAgentEnvironmentReplacesToken(t *testing.T) {
	base := []string{
		"PATH=C:\\Windows",
		"sentinel_agent_token=old-token",
		"OTHER=value",
	}
	environment := agentEnvironment(base, "new-token")
	joined := strings.Join(environment, "\n")
	if strings.Contains(joined, "old-token") {
		t.Fatalf("old agent token remained in environment: %q", environment)
	}
	if !strings.Contains(joined, "SENTINEL_AGENT_TOKEN=new-token") {
		t.Fatalf("new agent token missing from environment: %q", environment)
	}
	if !strings.Contains(joined, "PATH=C:\\Windows") || !strings.Contains(joined, "OTHER=value") {
		t.Fatalf("unrelated environment entries were dropped: %q", environment)
	}
	if empty := agentEnvironment(base, ""); strings.Contains(strings.Join(empty, "\n"), "SENTINEL_AGENT_TOKEN=") {
		t.Fatalf("empty token should remove the variable: %q", empty)
	}
}

func TestStandalonePluginEnvironmentOverridesSentinels(t *testing.T) {
	base := []string{
		"PATH=C:\\Windows",
		"SENTINEL_CORE_URL=http://example.invalid",
		"SENTINEL_AGENT_TOKEN=old-token",
		"SENTINEL_PLUGIN_PORT=9999",
		"MONITOR_USERNAME=admin",
		"MONITOR_PASSWORD=secret",
		"KEEP=yes",
	}
	environment := standalonePluginEnvironment(base, "http://127.0.0.1:8081", "new-token", 9101)
	joined := strings.Join(environment, "\n")
	for _, unwanted := range []string{"old-token", "9999", "MONITOR_USERNAME", "MONITOR_PASSWORD", "example.invalid"} {
		if strings.Contains(joined, unwanted) {
			t.Fatalf("stale value %q remained in plugin environment: %q", unwanted, environment)
		}
	}
	for _, wanted := range []string{
		"SENTINEL_CORE_URL=http://127.0.0.1:8081",
		"SENTINEL_AGENT_TOKEN=new-token",
		"SENTINEL_PLUGIN_PORT=9101",
		"PATH=C:\\Windows",
		"KEEP=yes",
	} {
		if !strings.Contains(joined, wanted) {
			t.Fatalf("plugin environment missing %q: %q", wanted, environment)
		}
	}
}

func TestCollectStandalonePluginsHashAndOrder(t *testing.T) {
	root := t.TempDir()
	plugins := filepath.Join(root, "plugins")
	if err := os.MkdirAll(plugins, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(plugins, "b.exe"), []byte("beta"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(plugins, "a.exe"), []byte("alpha"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(plugins, "notes.txt"), []byte("ignore"), 0o644); err != nil {
		t.Fatal(err)
	}
	programs, err := collectStandalonePlugins(plugins)
	if err != nil {
		t.Fatalf("collectStandalonePlugins error: %v", err)
	}
	if len(programs) != 2 || programs[0].Name != "a.exe" || programs[1].Name != "b.exe" {
		t.Fatalf("plugins = %+v, want a.exe then b.exe", programs)
	}
	if programs[0].SHA256 != "8ed3f6ad685b959ead7022518e1af76cd816f8e8ec7ccdda1ed4018e8f2223f8" {
		t.Fatalf("a.exe SHA256 = %q", programs[0].SHA256)
	}
	if missing, err := collectStandalonePlugins(filepath.Join(root, "missing")); err != nil || len(missing) != 0 {
		t.Fatalf("missing plugin directory = %+v, %v; want empty nil error", missing, err)
	}
}

func TestShellExecuteInfoLayoutOn64Bit(t *testing.T) {
	if unsafe.Sizeof(uintptr(0)) != 8 {
		t.Skip("Windows x64 layout test")
	}
	if runtime.GOOS != "windows" {
		t.Skip("Windows-only layout")
	}
	if size := unsafe.Sizeof(shellExecuteInfo{}); size != 112 {
		t.Fatalf("shellExecuteInfo size = %d, want 112", size)
	}
}
