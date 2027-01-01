package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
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
	crypt32DLL              = syscall.NewLazyDLL("crypt32.dll")
	kernel32DLL             = syscall.NewLazyDLL("kernel32.dll")
	procCryptProtectData    = crypt32DLL.NewProc("CryptProtectData")
	procCryptUnprotectData  = crypt32DLL.NewProc("CryptUnprotectData")
	procLocalFree           = kernel32DLL.NewProc("LocalFree")
	cryptProtectUIForbidden = uintptr(0x1)
)

func configPath(dataDir string) string {
	return filepath.Join(dataDir, "config.dat")
}

func loadSavedConfig(dataDir string) (savedConfig, error) {
	encoded, err := os.ReadFile(configPath(dataDir))
	if err != nil {
		return savedConfig{}, err
	}
	decoded, err := base64.StdEncoding.DecodeString(string(encoded))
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
	if cfg.Username == "" || cfg.Password == "" || cfg.AgentToken == "" {
		return savedConfig{}, errors.New("saved configuration is incomplete")
	}
	if !isValidAgentToken(cfg.AgentToken) {
		return savedConfig{}, errors.New("saved agent token is not a 64-character hexadecimal value")
	}
	return cfg, nil
}

func isValidAgentToken(token string) bool {
	if len(token) != 64 {
		return false
	}
	for _, r := range token {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') && (r < 'A' || r > 'F') {
			return false
		}
	}
	return true
}

func saveConfig(dataDir string, cfg savedConfig) error {
	plain, err := json.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("encode configuration: %w", err)
	}
	protected, err := protectData(plain)
	if err != nil {
		return fmt.Errorf("encrypt configuration: %w", err)
	}
	encoded := base64.StdEncoding.EncodeToString(protected)
	targetPath := configPath(dataDir)
	tempPath := targetPath + ".tmp"
	if err := os.WriteFile(tempPath, []byte(encoded), 0o600); err != nil {
		return fmt.Errorf("write configuration: %w", err)
	}
	if err := os.Rename(tempPath, targetPath); err != nil {
		_ = os.Remove(tempPath)
		return fmt.Errorf("replace configuration: %w", err)
	}
	reloaded, err := loadSavedConfig(dataDir)
	if err != nil {
		return fmt.Errorf("verify saved configuration: %w", err)
	}
	if reloaded.AgentToken != cfg.AgentToken {
		return errors.New("verify saved configuration: agent token mismatch after reload")
	}
	return nil
}

func protectData(data []byte) ([]byte, error) {
	return cryptData(procCryptProtectData, data)
}

func unprotectData(data []byte) ([]byte, error) {
	return cryptData(procCryptUnprotectData, data)
}

func cryptData(proc *syscall.LazyProc, data []byte) ([]byte, error) {
	var input dataBlob
	if len(data) > 0 {
		input = dataBlob{cbData: uint32(len(data)), pbData: &data[0]}
	}
	var output dataBlob
	var result uintptr
	var callErr error
	if proc.Name == "CryptUnprotectData" {
		result, _, callErr = proc.Call(
			uintptr(unsafe.Pointer(&input)),
			0,
			0,
			0,
			0,
			0,
			uintptr(unsafe.Pointer(&output)),
		)
	} else {
		result, _, callErr = proc.Call(
			uintptr(unsafe.Pointer(&input)),
			0,
			0,
			0,
			0,
			cryptProtectUIForbidden,
			uintptr(unsafe.Pointer(&output)),
		)
	}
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
