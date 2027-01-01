package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"supheli-aktivite-araci/go-service/internal/store"
)

func TestProtectDataRoundTrip(t *testing.T) {
	secret := []byte(`{"username":"admin","password":"example-password","agent_token":"00"}`)
	protected, err := protectData(secret)
	if err != nil {
		t.Fatalf("protectData() error = %v", err)
	}
	if bytes.Contains(protected, secret) {
		t.Fatal("protected data still contains the plaintext")
	}
	plain, err := unprotectData(protected)
	if err != nil {
		t.Fatalf("unprotectData() error = %v", err)
	}
	if !bytes.Equal(plain, secret) {
		t.Fatalf("unprotectData() = %q, want %q", plain, secret)
	}
}

func TestCertificateGeneration(t *testing.T) {
	root := t.TempDir()
	paths := certificatePaths{
		caDir:      filepath.Join(root, "ca"),
		caKey:      filepath.Join(root, "ca", "root-key.pem"),
		caCert:     filepath.Join(root, "ca", "root.cer"),
		serverDir:  filepath.Join(root, "certs"),
		serverCert: filepath.Join(root, "certs", "localhost.crt"),
		serverKey:  filepath.Join(root, "certs", "localhost-key.pem"),
	}
	for _, dir := range []string{paths.caDir, paths.serverDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	caKey, caCert, err := loadOrCreateCA(paths)
	if err != nil {
		t.Fatalf("loadOrCreateCA() error = %v", err)
	}
	if err := ensureServerCertificate(paths, caKey, caCert); err != nil {
		t.Fatalf("ensureServerCertificate() error = %v", err)
	}
	serverPEM, err := os.ReadFile(paths.serverCert)
	if err != nil {
		t.Fatal(err)
	}
	serverCert, err := parsePEMCertificate(serverPEM)
	if err != nil {
		t.Fatalf("parsePEMCertificate() error = %v", err)
	}
	if err := serverCert.CheckSignatureFrom(caCert); err != nil {
		t.Fatalf("server certificate signature error = %v", err)
	}
	if err := serverCert.VerifyHostname("localhost"); err != nil {
		t.Fatalf("VerifyHostname(localhost) error = %v", err)
	}
	pool, err := loadRootPool(paths.caCert)
	if err != nil {
		t.Fatalf("loadRootPool() error = %v", err)
	}
	intermediates := x509.NewCertPool()
	intermediates.AddCert(caCert)
	if _, err := serverCert.Verify(x509.VerifyOptions{
		DNSName:       "localhost",
		Roots:         pool,
		Intermediates: intermediates,
	}); err != nil {
		t.Fatalf("server certificate verification error = %v", err)
	}
	reloadedKey, reloadedCert, err := loadOrCreateCA(paths)
	if err != nil {
		t.Fatalf("second loadOrCreateCA() error = %v", err)
	}
	if !reloadedCert.Equal(caCert) || !reloadedKey.PublicKey.Equal(&caKey.PublicKey) {
		t.Fatal("existing CA was replaced unexpectedly")
	}
}

func TestAppendPathEntry(t *testing.T) {
	if got := appendPathEntry("", `C:\Program Files\SentinelEDR`); got != `C:\Program Files\SentinelEDR` {
		t.Fatalf("appendPathEntry(empty) = %q", got)
	}
	if got := appendPathEntry(`C:\Windows;C:\Tools`, `C:\Program Files\SentinelEDR`); got != `C:\Windows;C:\Tools;C:\Program Files\SentinelEDR` {
		t.Fatalf("appendPathEntry = %q", got)
	}
	for _, existing := range []string{
		`C:\Program Files\SentinelEDR`,
		`C:\Windows;C:\Program Files\SentinelEDR`,
		`C:\Windows;"C:\Program Files\SentinelEDR";C:\Tools`,
		`C:\Windows;C:\Program Files\SentinelEDR\`,
		`c:\windows;c:\program files\sentineledr`,
	} {
		if got := appendPathEntry(existing, `C:\Program Files\SentinelEDR`); got != existing {
			t.Fatalf("appendPathEntry changed existing PATH %q to %q", existing, got)
		}
	}
	if got := appendPathEntry(`C:\Windows;`, `C:\Program Files\SentinelEDR`); got != `C:\Windows;C:\Program Files\SentinelEDR` {
		t.Fatalf("appendPathEntry trailing semicolon = %q", got)
	}
}

func TestGenerateToken(t *testing.T) {
	token, err := generateToken()
	if err != nil {
		t.Fatalf("generateToken() error = %v", err)
	}
	if len(token) != 64 {
		t.Fatalf("token length = %d, want 64", len(token))
	}
	other, err := generateToken()
	if err != nil {
		t.Fatal(err)
	}
	if token == other {
		t.Fatal("generated tokens are identical")
	}
}

func TestCreateShortcutFile(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "SentinelLauncher.exe")
	if err := os.WriteFile(target, []byte("stub"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(dir, "Sentinel Monitor.lnk")
	if err := createShortcutFile(linkPath, target, dir, "Sentinel Monitor"); err != nil {
		t.Fatalf("createShortcutFile() error = %v", err)
	}
	info, err := os.Stat(linkPath)
	if err != nil {
		t.Fatalf("shortcut file was not created: %v", err)
	}
	if info.Size() == 0 {
		t.Fatal("shortcut file is empty")
	}
}

func TestDiscoverPluginExecutables(t *testing.T) {
	root := t.TempDir()
	pluginsDir := filepath.Join(root, "plugins")
	if err := os.MkdirAll(filepath.Join(pluginsDir, "nested"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"zeta.exe", "Alpha.EXE", "notes.txt"} {
		if err := os.WriteFile(filepath.Join(pluginsDir, name), []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(pluginsDir, "nested", "ignored.exe"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	programs, err := collectPluginPrograms(pluginsDir)
	if err != nil {
		t.Fatalf("collectPluginPrograms() error = %v", err)
	}
	if len(programs) != 2 || programs[0].Name != "Alpha.EXE" || programs[1].Name != "zeta.exe" {
		t.Fatalf("collectPluginPrograms() = %+v", programs)
	}
	expected := sha256.Sum256([]byte("zeta.exe"))
	if programs[1].SHA256 != hex.EncodeToString(expected[:]) {
		t.Fatalf("zeta.exe hash = %s", programs[1].SHA256)
	}

	missing, err := discoverPluginExecutables(filepath.Join(root, "missing"))
	if err != nil || len(missing) != 0 {
		t.Fatalf("discoverPluginExecutables(missing) = %v, %v", missing, err)
	}
}

func TestAssignPluginPortsAvoidsBusyPorts(t *testing.T) {
	programs := []pluginProgram{{Name: "a.exe"}, {Name: "b.exe"}, {Name: "c.exe"}}
	busy := map[int]bool{9101: true, 9103: true}
	if err := assignPluginPorts(programs, 9101, func(port int) bool { return !busy[port] }); err != nil {
		t.Fatalf("assignPluginPorts() error = %v", err)
	}
	if programs[0].Port != 9102 || programs[1].Port != 9104 || programs[2].Port != 9105 {
		t.Fatalf("assigned ports = %d, %d, %d", programs[0].Port, programs[1].Port, programs[2].Port)
	}
}

func TestPluginEnvironmentOverridesSentinelVariables(t *testing.T) {
	environment := pluginEnvironment(
		[]string{
			"PATH=C:\\Windows",
			"SENTINEL_AGENT_TOKEN=old",
			"sentinel_plugin_port=1",
			"SENTINEL_CORE_URL=http://old",
			"MONITOR_USERNAME=admin",
			"MONITOR_PASSWORD=secret-password",
		},
		"http://127.0.0.1:8081", "token", 9102,
	)
	joined := strings.Join(environment, "\n")
	if !strings.Contains(joined, "PATH=C:\\Windows") {
		t.Fatal("inherited environment variable was dropped")
	}
	if strings.Contains(joined, "old") || strings.Contains(joined, "=1") ||
		strings.Contains(joined, "MONITOR_USERNAME") || strings.Contains(joined, "secret-password") {
		t.Fatalf("stale or sensitive environment variables were kept: %s", joined)
	}
	for _, expected := range []string{
		"SENTINEL_CORE_URL=http://127.0.0.1:8081",
		"SENTINEL_AGENT_TOKEN=token",
		"SENTINEL_PLUGIN_PORT=9102",
	} {
		if !strings.Contains(joined, expected) {
			t.Fatalf("plugin environment is missing %q: %s", expected, joined)
		}
	}
}

func TestWhitelistPluginProgramsAndCopyPlugins(t *testing.T) {
	root := t.TempDir()
	pluginsDir := filepath.Join(root, "plugins")
	if err := os.MkdirAll(pluginsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	pluginPath := filepath.Join(pluginsDir, "sample.exe")
	if err := os.WriteFile(pluginPath, []byte("plugin-binary"), 0o600); err != nil {
		t.Fatal(err)
	}
	programs, err := collectPluginPrograms(pluginsDir)
	if err != nil {
		t.Fatal(err)
	}
	databasePath := filepath.Join(root, "monitor.db")
	if err := whitelistPluginPrograms(databasePath, programs); err != nil {
		t.Fatalf("whitelistPluginPrograms() error = %v", err)
	}
	database, err := store.Open(databasePath)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	entries, err := database.ListWhitelistedHashes(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].SHA256 != programs[0].SHA256 || entries[0].ProcessName != "sample.exe" {
		t.Fatalf("whitelist entries = %+v", entries)
	}

	targetDir := filepath.Join(root, "installed", "plugins")
	if err := copyPluginDirectory(pluginsDir, targetDir); err != nil {
		t.Fatalf("copyPluginDirectory() error = %v", err)
	}
	copied, err := os.ReadFile(filepath.Join(targetDir, "sample.exe"))
	if err != nil || string(copied) != "plugin-binary" {
		t.Fatalf("copied plugin = %q, %v", copied, err)
	}
}
