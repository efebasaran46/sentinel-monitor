package main

import (
	"bytes"
	"crypto/x509"
	"os"
	"path/filepath"
	"testing"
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
