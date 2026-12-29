package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	caValidityDays     = 3650
	serverValidityDays = 397
)

type certificatePaths struct {
	caDir      string
	caKey      string
	caCert     string
	serverDir  string
	serverCert string
	serverKey  string
}

func defaultCertificatePaths(dataDir string) certificatePaths {
	localData := os.Getenv("LOCALAPPDATA")
	if localData == "" {
		home, _ := os.UserHomeDir()
		localData = filepath.Join(home, "AppData", "Local")
	}
	caDir := filepath.Join(localData, "KasaLocalCA")
	serverDir := filepath.Join(dataDir, "certs")
	return certificatePaths{
		caDir:      caDir,
		caKey:      filepath.Join(caDir, "root-key.pem"),
		caCert:     filepath.Join(caDir, "root.cer"),
		serverDir:  serverDir,
		serverCert: filepath.Join(serverDir, "localhost.crt"),
		serverKey:  filepath.Join(serverDir, "localhost-key.pem"),
	}
}

func ensureCertificates(paths certificatePaths) error {
	if err := os.MkdirAll(paths.caDir, 0o700); err != nil {
		return fmt.Errorf("create CA directory: %w", err)
	}
	if err := os.MkdirAll(paths.serverDir, 0o700); err != nil {
		return fmt.Errorf("create certificate directory: %w", err)
	}

	caKey, caCert, err := loadOrCreateCA(paths)
	if err != nil {
		return err
	}
	if err := ensureServerCertificate(paths, caKey, caCert); err != nil {
		return err
	}
	return trustCA(paths.caCert)
}

func loadOrCreateCA(paths certificatePaths) (*rsa.PrivateKey, *x509.Certificate, error) {
	keyInfo, keyErr := os.Stat(paths.caKey)
	certInfo, certErr := os.Stat(paths.caCert)
	if (keyErr == nil) != (certErr == nil) {
		return nil, nil, errors.New("only one local CA file exists; review the files for a secure setup")
	}
	if keyErr == nil && certErr == nil && keyInfo != nil && certInfo != nil {
		keyPEM, readKeyErr := os.ReadFile(paths.caKey)
		certDER, readCertErr := os.ReadFile(paths.caCert)
		if readKeyErr == nil && readCertErr == nil {
			key, keyParseErr := parsePrivateKey(keyPEM)
			cert, certParseErr := x509.ParseCertificate(certDER)
			if keyParseErr == nil && certParseErr == nil && cert.IsCA &&
				cert.NotAfter.After(time.Now().Add(24*time.Hour)) &&
				key.PublicKey.Equal(cert.PublicKey) {
				return key, cert, nil
			}
		}
	}

	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		return nil, nil, fmt.Errorf("generate local CA key: %w", err)
	}
	now := time.Now().UTC()
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, err
	}
	subject := pkix.Name{CommonName: "Kasa Local Development CA"}
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               subject,
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(time.Duration(caValidityDays) * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, nil, fmt.Errorf("create local CA certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, fmt.Errorf("parse local CA certificate: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: mustPKCS8(key)})
	if err := os.WriteFile(paths.caKey, keyPEM, 0o600); err != nil {
		return nil, nil, fmt.Errorf("write local CA key: %w", err)
	}
	if err := os.WriteFile(paths.caCert, der, 0o644); err != nil {
		return nil, nil, fmt.Errorf("write local CA certificate: %w", err)
	}
	return key, cert, nil
}

func ensureServerCertificate(paths certificatePaths, caKey *rsa.PrivateKey, caCert *x509.Certificate) error {
	names, addresses := localCertificateNames()
	valid := false
	certPEM, certErr := os.ReadFile(paths.serverCert)
	keyPEM, keyErr := os.ReadFile(paths.serverKey)
	if certErr == nil && keyErr == nil {
		key, keyParseErr := parsePrivateKey(keyPEM)
		cert, certParseErr := parsePEMCertificate(certPEM)
		if keyParseErr == nil && certParseErr == nil &&
			cert.NotAfter.After(time.Now().Add(24*time.Hour)) &&
			key.PublicKey.Equal(cert.PublicKey) &&
			cert.CheckSignatureFrom(caCert) == nil &&
			certificateCovers(cert, names, addresses) {
			valid = true
		}
	}
	if valid {
		return nil
	}

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return fmt.Errorf("generate server key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: names[0]},
		NotBefore:    now.Add(-5 * time.Minute),
		NotAfter:     now.Add(time.Duration(serverValidityDays) * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     names,
		IPAddresses:  addresses,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, caCert, &key.PublicKey, caKey)
	if err != nil {
		return fmt.Errorf("create server certificate: %w", err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: mustPKCS8(key)})
	if err := os.WriteFile(paths.serverKey, keyPEM, 0o600); err != nil {
		return fmt.Errorf("write server key: %w", err)
	}
	if err := os.WriteFile(paths.serverCert, certPEM, 0o644); err != nil {
		return fmt.Errorf("write server certificate: %w", err)
	}
	return nil
}

func trustCA(caCertPath string) error {
	trusted, err := exec.Command("certutil", "-user", "-addstore", "-f", "Root", caCertPath).CombinedOutput()
	if err != nil {
		output := strings.TrimSpace(string(trusted))
		if output != "" {
			return fmt.Errorf("trust local CA certificate: %w: %s", err, output)
		}
		return fmt.Errorf("trust local CA certificate: %w", err)
	}
	return nil
}

func certificateCovers(cert *x509.Certificate, names []string, addresses []net.IP) bool {
	dnsSet := make(map[string]bool, len(cert.DNSNames))
	for _, name := range cert.DNSNames {
		dnsSet[strings.ToLower(name)] = true
	}
	ipSet := make(map[string]bool, len(cert.IPAddresses))
	for _, address := range cert.IPAddresses {
		ipSet[address.String()] = true
	}
	for _, name := range names {
		if !dnsSet[strings.ToLower(name)] {
			return false
		}
	}
	for _, address := range addresses {
		if !ipSet[address.String()] {
			return false
		}
	}
	return true
}

func localCertificateNames() ([]string, []net.IP) {
	hostname, _ := os.Hostname()
	dnsNames := map[string]bool{"localhost": true}
	if hostname != "" {
		dnsNames[hostname] = true
	}
	ips := map[string]net.IP{
		"127.0.0.1": net.ParseIP("127.0.0.1"),
		"::1":       net.ParseIP("::1"),
	}
	if hostname != "" {
		if resolved, err := net.LookupIP(hostname); err == nil {
			for _, address := range resolved {
				ips[address.String()] = address
			}
		}
	}
	if interfaces, err := net.Interfaces(); err == nil {
		for _, iface := range interfaces {
			addresses, addressErr := iface.Addrs()
			if addressErr != nil {
				continue
			}
			for _, raw := range addresses {
				var address net.IP
				switch value := raw.(type) {
				case *net.IPNet:
					address = value.IP
				case *net.IPAddr:
					address = value.IP
				}
				if address != nil && !address.IsUnspecified() {
					ips[address.String()] = address
				}
			}
		}
	}
	names := make([]string, 0, len(dnsNames))
	for name := range dnsNames {
		names = append(names, name)
	}
	sort.Strings(names)
	addresses := make([]net.IP, 0, len(ips))
	for _, address := range ips {
		addresses = append(addresses, address)
	}
	sort.Slice(addresses, func(i, j int) bool {
		return addresses[i].String() < addresses[j].String()
	})
	return names, addresses
}

func loadRootPool(caCertPath string) (*x509.CertPool, error) {
	der, err := os.ReadFile(caCertPath)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, errors.New("could not load the local CA certificate")
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return pool, nil
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, fmt.Errorf("generate certificate serial: %w", err)
	}
	return serial, nil
}

func mustPKCS8(key *rsa.PrivateKey) []byte {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		panic(err)
	}
	return der
}

func parsePrivateKey(data []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("private key is not PEM encoded")
	}
	if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		rsaKey, ok := key.(*rsa.PrivateKey)
		if !ok {
			return nil, errors.New("private key is not RSA")
		}
		return rsaKey, nil
	}
	return x509.ParsePKCS1PrivateKey(block.Bytes)
}

func parsePEMCertificate(data []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("certificate is not PEM encoded")
	}
	return x509.ParseCertificate(block.Bytes)
}
