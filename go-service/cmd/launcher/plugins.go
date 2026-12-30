package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"supheli-aktivite-araci/go-service/internal/store"
)

const (
	firstPluginPort = 9101
	lastPluginPort  = 65535
	createNoWindow  = 0x08000000
)

type pluginProgram struct {
	Name   string
	Path   string
	SHA256 string
	Port   int
}

type runningPlugin struct {
	program pluginProgram
	cmd     *exec.Cmd
	logFile *os.File
}

func discoverPluginExecutables(pluginsDir string) ([]string, error) {
	entries, err := os.ReadDir(pluginsDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read plugin directory: %w", err)
	}
	var paths []string
	for _, entry := range entries {
		if entry.IsDir() || !strings.EqualFold(filepath.Ext(entry.Name()), ".exe") {
			continue
		}
		paths = append(paths, filepath.Join(pluginsDir, entry.Name()))
	}
	sort.Slice(paths, func(i, j int) bool {
		return strings.ToLower(paths[i]) < strings.ToLower(paths[j])
	})
	return paths, nil
}

func hashFileSHA256(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	digest := sha256.New()
	if _, err := io.Copy(digest, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(digest.Sum(nil)), nil
}

func collectPluginPrograms(pluginsDir string) ([]pluginProgram, error) {
	paths, err := discoverPluginExecutables(pluginsDir)
	if err != nil {
		return nil, err
	}
	programs := make([]pluginProgram, 0, len(paths))
	for _, path := range paths {
		hash, err := hashFileSHA256(path)
		if err != nil {
			return nil, fmt.Errorf("hash plugin %s: %w", filepath.Base(path), err)
		}
		programs = append(programs, pluginProgram{
			Name:   filepath.Base(path),
			Path:   path,
			SHA256: hash,
		})
	}
	return programs, nil
}

func assignPluginPorts(programs []pluginProgram, startPort int, available func(int) bool) error {
	used := make(map[int]bool, len(programs))
	next := startPort
	for index := range programs {
		for next <= lastPluginPort && (used[next] || !available(next)) {
			next++
		}
		if next > lastPluginPort {
			return fmt.Errorf("no free loopback port is available for plugin %s", programs[index].Name)
		}
		programs[index].Port = next
		used[next] = true
		next++
	}
	return nil
}

func whitelistPluginPrograms(databasePath string, programs []pluginProgram) error {
	if len(programs) == 0 {
		return nil
	}
	database, err := store.Open(databasePath)
	if err != nil {
		return fmt.Errorf("open database for plugin whitelist: %w", err)
	}
	defer database.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	for _, program := range programs {
		if _, err := database.AddWhitelistedHash(ctx, program.SHA256, program.Name, program.Path, time.Now().UTC()); err != nil {
			return fmt.Errorf("whitelist plugin %s: %w", program.Name, err)
		}
	}
	return nil
}

func pluginEnvironment(base []string, coreURL, agentToken string, port int) []string {
	environment := make([]string, 0, len(base)+3)
	for _, entry := range base {
		upper := strings.ToUpper(entry)
		if strings.HasPrefix(upper, "SENTINEL_CORE_URL=") ||
			strings.HasPrefix(upper, "SENTINEL_AGENT_TOKEN=") ||
			strings.HasPrefix(upper, "SENTINEL_PLUGIN_PORT=") ||
			strings.HasPrefix(upper, "MONITOR_USERNAME=") ||
			strings.HasPrefix(upper, "MONITOR_PASSWORD=") {
			continue
		}
		environment = append(environment, entry)
	}
	return append(environment,
		"SENTINEL_CORE_URL="+coreURL,
		"SENTINEL_AGENT_TOKEN="+agentToken,
		fmt.Sprintf("SENTINEL_PLUGIN_PORT=%d", port),
	)
}

func startPluginPrograms(programs []pluginProgram, dataDir, coreURL, agentToken string) []*runningPlugin {
	started := make([]*runningPlugin, 0, len(programs))
	for _, program := range programs {
		logName := "plugin-" + strings.TrimSuffix(program.Name, filepath.Ext(program.Name)) + ".log"
		logPath := filepath.Join(dataDir, logName)
		logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			fmt.Printf("Warning: could not open plugin log for %s: %v\n", program.Name, err)
			continue
		}
		command := exec.Command(program.Path)
		command.Dir = filepath.Dir(program.Path)
		command.Env = pluginEnvironment(os.Environ(), coreURL, agentToken, program.Port)
		command.Stdout = logFile
		command.Stderr = logFile
		command.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
		if err := command.Start(); err != nil {
			_ = logFile.Close()
			fmt.Printf("Warning: could not start plugin %s: %v\n", program.Name, err)
			continue
		}
		started = append(started, &runningPlugin{program: program, cmd: command, logFile: logFile})
		fmt.Printf("Started plugin %s on 127.0.0.1:%d\n", program.Name, program.Port)
	}
	return started
}

func stopPlugins(plugins []*runningPlugin) {
	for _, plugin := range plugins {
		if plugin.cmd != nil && plugin.cmd.Process != nil {
			_ = plugin.cmd.Process.Kill()
		}
	}
	for _, plugin := range plugins {
		if plugin.cmd != nil {
			_ = plugin.cmd.Wait()
		}
		if plugin.logFile != nil {
			_ = plugin.logFile.Close()
		}
	}
}

func copyPluginDirectory(sourceDir, targetDir string) error {
	paths, err := discoverPluginExecutables(sourceDir)
	if err != nil {
		return err
	}
	if len(paths) == 0 {
		return nil
	}
	if err := os.MkdirAll(targetDir, 0o755); err != nil {
		return fmt.Errorf("create plugin install directory: %w", err)
	}
	for _, path := range paths {
		target := filepath.Join(targetDir, filepath.Base(path))
		if samePath(path, target) {
			continue
		}
		if err := copyFile(path, target); err != nil {
			return fmt.Errorf("copy plugin %s: %w", filepath.Base(path), err)
		}
	}
	return nil
}
