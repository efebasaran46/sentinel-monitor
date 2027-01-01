package main

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

type savedConfig struct {
	Username   string `json:"username"`
	Password   string `json:"password"`
	AgentToken string `json:"agent_token"`
}

type dataBlob struct {
	cbData uint32
	pbData *byte
}

var (
	crypt32DLL             = syscall.NewLazyDLL("crypt32.dll")
	kernel32DLL            = syscall.NewLazyDLL("kernel32.dll")
	procCryptUnprotectData = crypt32DLL.NewProc("CryptUnprotectData")
	procLocalFree          = kernel32DLL.NewProc("LocalFree")
)

func localDataDir() (string, error) {
	localData := os.Getenv("LOCALAPPDATA")
	if localData == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("locate local application data: %w", err)
		}
		localData = filepath.Join(home, "AppData", "Local")
	}
	return filepath.Join(localData, "SentinelEDR"), nil
}

func configPath(dataDir string) string {
	return filepath.Join(dataDir, "config.dat")
}

func defaultCAPath() (string, error) {
	localData := os.Getenv("LOCALAPPDATA")
	if localData == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("locate local application data: %w", err)
		}
		localData = filepath.Join(home, "AppData", "Local")
	}
	return filepath.Join(localData, "KasaLocalCA", "root.cer"), nil
}

func loadSavedConfig(dataDir string) (savedConfig, error) {
	encoded, err := os.ReadFile(configPath(dataDir))
	if err != nil {
		return savedConfig{}, err
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(encoded)))
	if err != nil {
		return savedConfig{}, fmt.Errorf("decode saved configuration: %w", err)
	}
	plain, err := unprotectData(decoded)
	if err != nil {
		return savedConfig{}, fmt.Errorf("decrypt saved configuration: %w", err)
	}
	var cfg savedConfig
	if err := json.Unmarshal(plain, &cfg); err != nil {
		return savedConfig{}, fmt.Errorf("parse saved configuration: %w", err)
	}
	if strings.TrimSpace(cfg.Username) == "" || cfg.Password == "" {
		return savedConfig{}, errors.New("saved configuration is incomplete")
	}
	return cfg, nil
}

func unprotectData(data []byte) ([]byte, error) {
	var input dataBlob
	if len(data) > 0 {
		input = dataBlob{cbData: uint32(len(data)), pbData: &data[0]}
	}
	var output dataBlob
	result, _, callErr := procCryptUnprotectData.Call(
		uintptr(unsafe.Pointer(&input)),
		0,
		0,
		0,
		0,
		0,
		uintptr(unsafe.Pointer(&output)),
	)
	if result == 0 {
		return nil, fmt.Errorf("Windows DPAPI failed: %w", callErr)
	}
	if output.pbData == nil || output.cbData == 0 {
		return nil, errors.New("empty protected data")
	}
	defer procLocalFree.Call(uintptr(unsafe.Pointer(output.pbData)))
	plain := unsafe.Slice(output.pbData, output.cbData)
	copied := make([]byte, len(plain))
	copy(copied, plain)
	return copied, nil
}

func loadRootPool(caCertPath string) (*x509.CertPool, error) {
	data, err := os.ReadFile(caCertPath)
	if err != nil {
		return nil, fmt.Errorf("read local CA certificate: %w", err)
	}
	pool := x509.NewCertPool()
	cert, derErr := x509.ParseCertificate(data)
	if derErr == nil {
		pool.AddCert(cert)
		return pool, nil
	}
	added := false
	for {
		block, rest := pem.Decode(data)
		if block == nil {
			break
		}
		data = rest
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, errors.New("could not load the local CA certificate")
		}
		pool.AddCert(cert)
		added = true
	}
	if !added {
		return nil, errors.New("could not load the local CA certificate")
	}
	return pool, nil
}
