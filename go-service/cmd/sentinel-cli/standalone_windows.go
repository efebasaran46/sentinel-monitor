package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"supheli-aktivite-araci/go-service/internal/store"
)

const (
	firstPluginPort = 9101
	lastPluginPort  = 65535
	createNoWindow  = 0x08000000
	swHide          = 0
)

var (
	advapi32DLL             = syscall.NewLazyDLL("advapi32.dll")
	shell32DLL              = syscall.NewLazyDLL("shell32.dll")
	procGetCurrentProcess   = kernel32DLL.NewProc("GetCurrentProcess")
	procOpenProcessToken    = advapi32DLL.NewProc("OpenProcessToken")
	procGetTokenInformation = advapi32DLL.NewProc("GetTokenInformation")
	procCloseHandle         = kernel32DLL.NewProc("CloseHandle")
	procWaitForSingleObject = kernel32DLL.NewProc("WaitForSingleObject")
	procTerminateProcess    = kernel32DLL.NewProc("TerminateProcess")
	procShellExecuteExW     = shell32DLL.NewProc("ShellExecuteExW")
)

type managedProcess struct {
	cmd     *exec.Cmd
	process syscall.Handle
	logFile *os.File
}

func (p *managedProcess) Stop() {
	if p == nil {
		return
	}
	if p.cmd != nil {
		if p.cmd.Process != nil {
			_ = p.cmd.Process.Kill()
		}
		_ = p.cmd.Wait()
		p.cmd = nil
	}
	if p.process != 0 {
		_, _, _ = procTerminateProcess.Call(uintptr(p.process), 1)
		_, _, _ = procWaitForSingleObject.Call(uintptr(p.process), 5000)
		_, _, _ = procCloseHandle.Call(uintptr(p.process))
		p.process = 0
	}
	if p.logFile != nil {
		_ = p.logFile.Close()
		p.logFile = nil
	}
}

func isPortAvailable(network, address string) bool {
	listener, err := net.Listen(network, address)
	if err != nil {
		return false
	}
	_ = listener.Close()
	return true
}

func findStandaloneExecutable(exeDir, name string) (string, error) {
	direct := filepath.Join(exeDir, name)
	if info, err := os.Stat(direct); err == nil && !info.IsDir() {
		return direct, nil
	}
	type candidate struct {
		path    string
		modTime int64
	}
	var candidates []candidate
	_ = filepath.WalkDir(exeDir, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if entry.IsDir() {
			lower := strings.ToLower(entry.Name())
			if path != exeDir && (lower == ".git" || lower == "node_modules" || lower == ".vs" ||
				lower == "sertificate" || lower == "contracts") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.EqualFold(entry.Name(), name) {
			return nil
		}
		info, infoErr := entry.Info()
		if infoErr != nil {
			return nil
		}
		candidates = append(candidates, candidate{path: path, modTime: info.ModTime().UnixNano()})
		return nil
	})
	if len(candidates) == 0 {
		return "", fmt.Errorf("%s was not found under %s", name, exeDir)
	}
	sort.Slice(candidates, func(i, j int) bool {
		return candidates[i].modTime > candidates[j].modTime
	})
	return candidates[0].path, nil
}

func isStandaloneElevated() bool {
	var token syscall.Handle
	current, _, _ := procGetCurrentProcess.Call()
	result, _, _ := procOpenProcessToken.Call(current, 0x0008, uintptr(unsafe.Pointer(&token)))
	if result == 0 {
		return false
	}
	defer procCloseHandle.Call(uintptr(token))
	var elevation struct {
		TokenIsElevated uint32
	}
	var returned uint32
	result, _, _ = procGetTokenInformation.Call(
		uintptr(token),
		20,
		uintptr(unsafe.Pointer(&elevation)),
		uintptr(unsafe.Sizeof(elevation)),
		uintptr(unsafe.Pointer(&returned)),
	)
	return result != 0 && elevation.TokenIsElevated != 0
}

func startHiddenManagedProcess(path, logPath string, environment []string) (*managedProcess, error) {
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open log %s: %w", logPath, err)
	}
	command := exec.Command(path)
	command.Dir = filepath.Dir(path)
	command.Env = environment
	command.Stdout = logFile
	command.Stderr = logFile
	command.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
	if err := command.Start(); err != nil {
		_ = logFile.Close()
		return nil, err
	}
	return &managedProcess{cmd: command, logFile: logFile}, nil
}

func agentEnvironment(base []string, agentToken string) []string {
	environment := make([]string, 0, len(base)+1)
	for _, entry := range base {
		if strings.HasPrefix(strings.ToUpper(entry), "SENTINEL_AGENT_TOKEN=") {
			continue
		}
		environment = append(environment, entry)
	}
	if agentToken != "" {
		environment = append(environment, "SENTINEL_AGENT_TOKEN="+agentToken)
	}
	return environment
}

func startStandaloneAgent(cfg standaloneConfig, logger *log.Logger) (*managedProcess, error) {
	if !isPortAvailable("tcp4", standaloneAgentAddr) {
		logger.Printf("local agent is already listening on %s; reusing it", standaloneAgentAddr)
		return nil, nil
	}
	exeDir := cfg.ExeDir
	if exeDir == "" {
		executable, err := os.Executable()
		if err != nil {
			return nil, fmt.Errorf("locate sentinel-cli executable: %w", err)
		}
		exeDir = filepath.Dir(executable)
	}
	agentPath, err := findStandaloneExecutable(exeDir, "cpp-agent.exe")
	if err != nil {
		return nil, fmt.Errorf("%w; build the C++ agent with the instructions in AGENTS.md", err)
	}
	if isStandaloneElevated() {
		return startHiddenManagedProcess(
			agentPath,
			filepath.Join(cfg.DataDir, "cpp-agent.log"),
			agentEnvironment(os.Environ(), cfg.AgentToken),
		)
	}
	handle, err := shellExecuteRunAsHidden(agentPath, filepath.Dir(agentPath))
	if err != nil {
		return nil, err
	}
	return &managedProcess{process: handle}, nil
}

type shellExecuteInfo struct {
	cbSize         uint32
	fMask          uint32
	hwnd           uintptr
	lpVerb         *uint16
	lpFile         *uint16
	lpParameters   *uint16
	lpDirectory    *uint16
	nShow          int32
	hInstApp       uintptr
	lpIDList       uintptr
	lpClass        *uint16
	hkeyClass      syscall.Handle
	dwHotKey       uint32
	hIconOrMonitor uintptr
	hProcess       syscall.Handle
}

func shellExecuteRunAsHidden(file, directory string) (syscall.Handle, error) {
	verb, err := syscall.UTF16PtrFromString("runas")
	if err != nil {
		return 0, err
	}
	filePointer, err := syscall.UTF16PtrFromString(file)
	if err != nil {
		return 0, err
	}
	directoryPointer, err := syscall.UTF16PtrFromString(directory)
	if err != nil {
		return 0, err
	}
	const (
		seeMaskNoCloseProcess = 0x00000040
		seeMaskNoAsync        = 0x00000100
		seeMaskFlagNoUI       = 0x00000400
	)
	info := shellExecuteInfo{
		fMask:       seeMaskNoCloseProcess | seeMaskNoAsync | seeMaskFlagNoUI,
		lpVerb:      verb,
		lpFile:      filePointer,
		lpDirectory: directoryPointer,
		nShow:       swHide,
	}
	info.cbSize = uint32(unsafe.Sizeof(info))
	result, _, callErr := procShellExecuteExW.Call(uintptr(unsafe.Pointer(&info)))
	if result == 0 {
		if errors.Is(callErr, syscall.Errno(1223)) {
			return 0, errors.New("administrator privileges were declined")
		}
		return 0, fmt.Errorf("request administrator privileges for cpp-agent.exe: %w", callErr)
	}
	if info.hProcess == 0 {
		return 0, errors.New("start elevated cpp-agent.exe: no process handle was returned")
	}
	return info.hProcess, nil
}

type standalonePluginProgram struct {
	Name   string
	Path   string
	SHA256 string
	Port   int
}

func discoverStandalonePlugins(pluginsDir string) ([]string, error) {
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

func collectStandalonePlugins(pluginsDir string) ([]standalonePluginProgram, error) {
	paths, err := discoverStandalonePlugins(pluginsDir)
	if err != nil {
		return nil, err
	}
	programs := make([]standalonePluginProgram, 0, len(paths))
	for _, path := range paths {
		file, err := os.Open(path)
		if err != nil {
			return nil, fmt.Errorf("open plugin %s: %w", filepath.Base(path), err)
		}
		digest := sha256.New()
		_, copyErr := io.Copy(digest, file)
		closeErr := file.Close()
		if copyErr != nil {
			return nil, fmt.Errorf("hash plugin %s: %w", filepath.Base(path), copyErr)
		}
		if closeErr != nil {
			return nil, fmt.Errorf("hash plugin %s: %w", filepath.Base(path), closeErr)
		}
		programs = append(programs, standalonePluginProgram{
			Name:   filepath.Base(path),
			Path:   path,
			SHA256: hex.EncodeToString(digest.Sum(nil)),
		})
	}
	return programs, nil
}

func assignStandalonePluginPorts(programs []standalonePluginProgram) error {
	used := make(map[int]bool, len(programs))
	next := firstPluginPort
	for index := range programs {
		for next <= lastPluginPort && (used[next] || !isPortAvailable("tcp4", fmt.Sprintf("127.0.0.1:%d", next))) {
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

func whitelistStandalonePlugins(database *store.Store, programs []standalonePluginProgram) error {
	if len(programs) == 0 || database == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	for _, program := range programs {
		if _, err := database.AddWhitelistedHash(ctx, program.SHA256, program.Name, program.Path, time.Now().UTC()); err != nil {
			return fmt.Errorf("whitelist plugin %s: %w", program.Name, err)
		}
	}
	return nil
}

func standalonePluginEnvironment(base []string, coreURL, agentToken string, port int) []string {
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

func startStandalonePlugins(cfg standaloneConfig, database *store.Store, coreURL string, logger *log.Logger) []*managedProcess {
	exeDir := cfg.ExeDir
	if exeDir == "" {
		executable, err := os.Executable()
		if err != nil {
			logger.Printf("could not locate plugin directory: %v", err)
			return nil
		}
		exeDir = filepath.Dir(executable)
	}
	pluginsDir := filepath.Join(exeDir, "plugins")
	programs, err := collectStandalonePlugins(pluginsDir)
	if err != nil {
		logger.Printf("could not scan plugins: %v", err)
		return nil
	}
	if len(programs) == 0 {
		return nil
	}
	if err := assignStandalonePluginPorts(programs); err != nil {
		logger.Printf("could not allocate plugin ports: %v", err)
		return nil
	}
	if err := whitelistStandalonePlugins(database, programs); err != nil {
		logger.Printf("could not whitelist plugins: %v", err)
	}
	started := make([]*managedProcess, 0, len(programs))
	for _, program := range programs {
		logName := "plugin-" + strings.TrimSuffix(program.Name, filepath.Ext(program.Name)) + ".log"
		process, err := startHiddenManagedProcess(
			program.Path,
			filepath.Join(cfg.DataDir, logName),
			standalonePluginEnvironment(os.Environ(), coreURL, cfg.AgentToken, program.Port),
		)
		if err != nil {
			logger.Printf("could not start plugin %s: %v", program.Name, err)
			continue
		}
		started = append(started, process)
		logger.Printf("started plugin %s on 127.0.0.1:%d", program.Name, program.Port)
	}
	return started
}
