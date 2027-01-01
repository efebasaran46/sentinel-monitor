package main

import (
	"bufio"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

func main() {
	reader := bufio.NewReader(os.Stdin)
	if err := run(reader); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		fmt.Print("Press Enter to close this window...")
		readLine(reader)
		os.Exit(1)
	}
}

func run(reader *bufio.Reader) error {
	configure := flag.Bool("configure", false, "replace the saved login credentials and agent token")
	installElevated := flag.Bool("install-elevated", false, "copy the application to Program Files and create a shortcut")
	flag.Parse()

	exeDir, err := executableDirectory()
	if err != nil {
		return fmt.Errorf("locate launcher: %w", err)
	}
	if *installElevated {
		return runElevatedInstall(exeDir)
	}

	dataDir, err := localDataDir()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return fmt.Errorf("create data directory: %w", err)
	}

	monitorPath, err := findExecutable(exeDir, "monitor.exe")
	if err != nil {
		return fmt.Errorf("%w; build the Go service with: cd go-service; go build ./cmd/monitor", err)
	}
	agentPath, err := findExecutable(exeDir, "cpp-agent.exe")
	if err != nil {
		return fmt.Errorf("%w; build the C++ agent with the instructions in AGENTS.md", err)
	}
	cliPath, _ := findExecutable(exeDir, "sentinel-cli.exe")

	setupMode := strings.Contains(strings.ToLower(filepath.Base(mustExecutable())), "setup")
	installed, err := maybeInstall(exeDir, monitorPath, agentPath, cliPath, setupMode, reader)
	if err != nil {
		return err
	}
	if installed {
		return nil
	}

	cfg, loadErr := loadSavedConfig(dataDir)
	if loadErr != nil && !errors.Is(loadErr, os.ErrNotExist) {
		fmt.Printf("Saved configuration could not be loaded: %v\n", loadErr)
	}
	if *configure || loadErr != nil {
		cfg, err = promptCredentials(cfg, reader)
		if err != nil {
			return err
		}
		if err := saveConfig(dataDir, cfg); err != nil {
			return err
		}
		fmt.Println("Credentials and agent token were encrypted and saved with Windows DPAPI.")
	} else {
		fmt.Println("Loaded the saved configuration.")
	}

	if killed := terminateStaleProcesses("monitor.exe", "cpp-agent.exe"); killed > 0 {
		fmt.Printf("Stopped %d stale Sentinel Monitor process(es).\n", killed)
		time.Sleep(250 * time.Millisecond)
	}

	certs := defaultCertificatePaths(dataDir)
	if err := ensureCertificates(certs); err != nil {
		return err
	}

	if !isPortAvailable("tcp4", "0.0.0.0:8080") || !isPortAvailable("tcp4", "127.0.0.1:9090") {
		return errors.New("port 8080 or 9090 is already in use; close the existing service or agent first")
	}

	if err := os.Setenv("MONITOR_USERNAME", cfg.Username); err != nil {
		return err
	}
	if err := os.Setenv("MONITOR_PASSWORD", cfg.Password); err != nil {
		return err
	}
	if err := os.Setenv("SENTINEL_AGENT_TOKEN", cfg.AgentToken); err != nil {
		return err
	}
	if err := os.Setenv("MONITOR_TLS_CERT_FILE", certs.serverCert); err != nil {
		return err
	}
	if err := os.Setenv("MONITOR_TLS_KEY_FILE", certs.serverKey); err != nil {
		return err
	}
	if err := os.Setenv("MONITOR_DB_PATH", filepath.Join(dataDir, "monitor.db")); err != nil {
		return err
	}

	monitorLogPath := filepath.Join(dataDir, "monitor.log")
	monitorLog, err := os.OpenFile(monitorLogPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("open monitor log: %w", err)
	}
	defer monitorLog.Close()

	monitorCmd := exec.Command(monitorPath)
	monitorCmd.Dir = filepath.Dir(monitorPath)
	monitorCmd.Stdout = monitorLog
	monitorCmd.Stderr = monitorLog
	monitorCmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if err := monitorCmd.Start(); err != nil {
		return fmt.Errorf("start monitor: %w", err)
	}
	if err := setHighPriority(monitorCmd.Process.Pid); err != nil {
		fmt.Printf("Warning: could not set the monitor process priority: %v\n", err)
	}
	waitCh := make(chan error, 1)
	go func() {
		waitCh <- monitorCmd.Wait()
	}()

	comspec := os.Getenv("ComSpec")
	if comspec == "" {
		comspec = "cmd.exe"
	}
	agentParams := fmt.Sprintf(`/c start "" /HIGH "%s"`, agentPath)
	if err := shellExecute("runas", comspec, agentParams, filepath.Dir(agentPath), swHide); err != nil {
		_ = monitorCmd.Process.Kill()
		return fmt.Errorf("start the C++ agent with Administrator privileges: %w", err)
	}

	rootPool, err := loadRootPool(certs.caCert)
	if err != nil {
		_ = monitorCmd.Process.Kill()
		return fmt.Errorf("load local CA certificate: %w", err)
	}
	client := &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: rootPool, MinVersion: tls.VersionTLS12},
		},
	}
	if err := waitForHealth(client, waitCh, 25*time.Second); err != nil {
		_ = monitorCmd.Process.Kill()
		return fmt.Errorf("%w; see %s", err, monitorLogPath)
	}

	pluginsDir := filepath.Join(exeDir, "plugins")
	databasePath := filepath.Join(dataDir, "monitor.db")
	programs, err := collectPluginPrograms(pluginsDir)
	if err != nil {
		fmt.Printf("Warning: could not scan plugins: %v\n", err)
	}
	if len(programs) > 0 {
		if err := assignPluginPorts(programs, firstPluginPort, func(port int) bool {
			return isPortAvailable("tcp4", fmt.Sprintf("127.0.0.1:%d", port))
		}); err != nil {
			fmt.Printf("Warning: could not allocate plugin ports: %v\n", err)
			programs = nil
		} else if err := whitelistPluginPrograms(databasePath, programs); err != nil {
			fmt.Printf("Warning: could not whitelist plugins: %v\n", err)
		}
	}
	plugins := startPluginPrograms(programs, dataDir, "http://127.0.0.1:8081", cfg.AgentToken)

	if err := openBrowser("https://localhost:8080"); err != nil {
		fmt.Printf("Warning: could not open the browser automatically: %v\n", err)
	}
	fmt.Println("Sentinel Monitor is running.")
	fmt.Printf("Dashboard: https://localhost:8080\n")
	fmt.Printf("Username: %s\n", cfg.Username)
	fmt.Printf("Monitor log: %s\n", monitorLogPath)
	if len(programs) > 0 {
		fmt.Printf("Plugins: %d started from %s\n", len(plugins), pluginsDir)
	}
	fmt.Println("Press Ctrl+C to stop Sentinel Monitor.")

	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(signals)
	select {
	case err := <-waitCh:
		stopPlugins(plugins)
		if err != nil {
			return fmt.Errorf("monitor stopped: %w", err)
		}
		return nil
	case <-signals:
		stopPlugins(plugins)
		_ = monitorCmd.Process.Kill()
		<-waitCh
		return nil
	}
}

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

func promptCredentials(existing savedConfig, reader *bufio.Reader) (savedConfig, error) {
	username := existing.Username
	if username == "" {
		username = "admin"
	}
	fmt.Printf("Username [%s]: ", username)
	if value := readLine(reader); value != "" {
		username = strings.TrimSpace(value)
	}
	if username == "" {
		return savedConfig{}, errors.New("username cannot be empty")
	}
	for {
		fmt.Print("Password (minimum 12 characters): ")
		password := readPassword(reader)
		if len(password) < 12 {
			fmt.Println("Password must contain at least 12 characters.")
			continue
		}
		fmt.Print("Confirm password: ")
		confirmation := readPassword(reader)
		if password != confirmation {
			fmt.Println("Passwords do not match. Try again.")
			continue
		}
		token, err := generateToken()
		if err != nil {
			return savedConfig{}, err
		}
		return savedConfig{Username: username, Password: password, AgentToken: token}, nil
	}
}

func generateToken() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("generate agent token: %w", err)
	}
	return hex.EncodeToString(raw), nil
}

func maybeInstall(exeDir, monitorPath, agentPath, cliPath string, setupMode bool, reader *bufio.Reader) (bool, error) {
	installDir, err := programFilesDir()
	if err != nil {
		return false, nil
	}
	if samePath(exeDir, installDir) {
		return false, nil
	}
	fmt.Printf("Install Sentinel Monitor to %s and create a Desktop shortcut? ", installDir)
	if setupMode {
		fmt.Print("[Y/n]: ")
	} else {
		fmt.Print("[y/N]: ")
	}
	answer := strings.ToLower(readLine(reader))
	install := answer == "y" || answer == "yes" || (setupMode && answer == "")
	if !install {
		return false, nil
	}
	if cliPath == "" {
		fmt.Println("Warning: sentinel-cli.exe was not found; the terminal CLI will not be installed.")
	}
	if isElevated() {
		shortcutCreated, err := installFiles(monitorPath, agentPath, cliPath, installDir)
		if err != nil {
			return true, err
		}
		installedLauncher := filepath.Join(installDir, "SentinelLauncher.exe")
		if err := shellExecute("open", installedLauncher, "", installDir, swShowNormal); err != nil {
			return true, fmt.Errorf("start installed launcher: %w", err)
		}
		if shortcutCreated {
			fmt.Printf("Installed to %s. A Desktop shortcut was created.\n", installDir)
		} else {
			fmt.Printf("Installed to %s.\n", installDir)
		}
		return true, nil
	}
	self := mustExecutable()
	installArgs := fmt.Sprintf(`--install-elevated "%s"`, exeDir)
	if err := shellExecute("runas", self, installArgs, exeDir, swShowNormal); err != nil {
		return true, fmt.Errorf("start elevated installer: %w", err)
	}
	fmt.Println("The installer is starting. Approve the Windows Administrator prompt.")
	return true, nil
}

func runElevatedInstall(exeDir string) error {
	monitorPath, err := findExecutable(exeDir, "monitor.exe")
	if err != nil {
		return err
	}
	agentPath, err := findExecutable(exeDir, "cpp-agent.exe")
	if err != nil {
		return err
	}
	cliPath, _ := findExecutable(exeDir, "sentinel-cli.exe")
	installDir, err := programFilesDir()
	if err != nil {
		return err
	}
	if cliPath == "" {
		fmt.Println("Warning: sentinel-cli.exe was not found; the terminal CLI will not be installed.")
	}
	shortcutCreated, err := installFiles(monitorPath, agentPath, cliPath, installDir)
	if err != nil {
		return err
	}
	installedLauncher := filepath.Join(installDir, "SentinelLauncher.exe")
	if err := shellExecute("open", installedLauncher, "", installDir, swShowNormal); err != nil {
		return fmt.Errorf("start installed launcher: %w", err)
	}
	if shortcutCreated {
		fmt.Printf("Installed to %s. A Desktop shortcut was created.\n", installDir)
	} else {
		fmt.Printf("Installed to %s.\n", installDir)
	}
	return nil
}

func installFiles(monitorPath, agentPath, cliPath, installDir string) (bool, error) {
	if err := os.MkdirAll(installDir, 0o755); err != nil {
		return false, fmt.Errorf("create install directory: %w", err)
	}
	launcherPath := filepath.Join(installDir, "SentinelLauncher.exe")
	monitorTarget := filepath.Join(installDir, "monitor.exe")
	agentTarget := filepath.Join(installDir, "cpp-agent.exe")
	self := mustExecutable()
	if !samePath(self, launcherPath) {
		if err := copyFile(self, launcherPath); err != nil {
			return false, fmt.Errorf("copy launcher: %w", err)
		}
	}
	if !samePath(monitorPath, monitorTarget) {
		if err := copyFile(monitorPath, monitorTarget); err != nil {
			return false, fmt.Errorf("copy monitor: %w", err)
		}
	}
	if !samePath(agentPath, agentTarget) {
		if err := copyFile(agentPath, agentTarget); err != nil {
			return false, fmt.Errorf("copy agent: %w", err)
		}
	}
	if cliPath != "" {
		cliTarget := filepath.Join(installDir, "sentinel-cli.exe")
		if !samePath(cliPath, cliTarget) {
			if err := copyFile(cliPath, cliTarget); err != nil {
				return false, fmt.Errorf("copy sentinel-cli: %w", err)
			}
		}
	}
	pathChanged, err := addUserPath(installDir)
	if err != nil {
		fmt.Printf("Warning: could not add %s to the user PATH: %v\n", installDir, err)
	} else if pathChanged {
		fmt.Printf("Added %s to your user PATH; open a new terminal to run sentinel-cli.\n", installDir)
	}
	targetPlugins := filepath.Join(installDir, "plugins")
	launcherPlugins := filepath.Join(filepath.Dir(self), "plugins")
	if err := copyPluginDirectory(launcherPlugins, targetPlugins); err != nil {
		return false, fmt.Errorf("copy plugins: %w", err)
	}
	monitorPlugins := filepath.Join(filepath.Dir(monitorPath), "plugins")
	if !samePath(monitorPlugins, launcherPlugins) {
		if err := copyPluginDirectory(monitorPlugins, targetPlugins); err != nil {
			return false, fmt.Errorf("copy plugins: %w", err)
		}
	}
	if err := createDesktopShortcut(launcherPath, installDir); err != nil {
		fmt.Printf("Warning: could not create Desktop shortcut: %v\n", err)
		return false, nil
	}
	return true, nil
}

func waitForHealth(client *http.Client, waitCh <-chan error, timeout time.Duration) error {
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case err := <-waitCh:
			if err != nil {
				return fmt.Errorf("monitor exited before the dashboard became ready: %w", err)
			}
			return errors.New("monitor exited before the dashboard became ready")
		case <-deadline.C:
			return errors.New("timed out waiting for the HTTPS dashboard")
		case <-ticker.C:
			response, err := client.Get("https://localhost:8080/healthz")
			if err != nil {
				continue
			}
			_ = response.Body.Close()
			if response.StatusCode == http.StatusOK {
				return nil
			}
		}
	}
}

func samePath(left, right string) bool {
	return strings.EqualFold(filepath.Clean(left), filepath.Clean(right))
}

func mustExecutable() string {
	path, err := os.Executable()
	if err != nil {
		return ""
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err == nil {
		path = resolved
	}
	return path
}
