package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"supheli-aktivite-araci/go-service/internal/contract"
)

type cliOptions struct {
	help       bool
	baseURL    string
	command    string
	commandSet bool
	limit      int
}

type refreshResult struct {
	data refreshData
	err  error
}

type commandResult struct {
	command  uiCommand
	err      error
	response pluginActionResponse
}

func main() {
	options, err := parseArgs(os.Args[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		printUsage(os.Stderr)
		os.Exit(2)
	}
	if options.help {
		printUsage(os.Stdout)
		return
	}
	if err := runCLI(options); err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		os.Exit(1)
	}
}

func runCLI(options cliOptions) (returnErr error) {
	dataDir, err := localDataDir()
	if err != nil {
		return err
	}
	saved, err := loadSavedConfig(dataDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return errors.New("no saved Sentinel Monitor credentials were found; run SentinelLauncher.exe once and sign in, then try sentinel-cli again")
		}
		return fmt.Errorf("could not read saved credentials from %s: %v; run SentinelLauncher.exe again to save new credentials",
			configPath(dataDir), err)
	}

	reader := bufio.NewReader(os.Stdin)
	saved, err = promptCredentials(reader, os.Stderr, saved)
	if err != nil {
		return err
	}

	caPath, err := defaultCAPath()
	if err != nil {
		return err
	}
	roots, _ := loadRootPool(caPath)
	baseURL, err := normalizeBaseURL(options.baseURL)
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	probeContext, cancelProbe := context.WithTimeout(ctx, monitorProbeTimeout)
	monitorAvailable := probeMonitor(probeContext, baseURL, roots)
	cancelProbe()

	var runtime *standaloneRuntime
	var client *apiClient
	var live <-chan []byte
	if monitorAvailable {
		client, err = newAPIClient(baseURL, roots)
		if err != nil {
			return err
		}
		loginContext, cancelLogin := context.WithTimeout(ctx, 10*time.Second)
		err = client.Login(loginContext, saved.Username, saved.Password)
		cancelLogin()
		if err != nil {
			if isStatusCode(err, http.StatusUnauthorized) {
				return errors.New("credentials were rejected by Sentinel Monitor; run SentinelLauncher.exe --configure to update them")
			}
			if isStatusCode(err, http.StatusTooManyRequests) {
				return errors.New("too many login attempts; wait a few minutes and try again")
			}
			return fmt.Errorf("could not authenticate with Sentinel Monitor at %s: %w", baseURL, err)
		}
	} else {
		executable, exeErr := os.Executable()
		if exeErr != nil {
			return fmt.Errorf("locate sentinel-cli executable: %w", exeErr)
		}
		runtime, err = startStandalone(standaloneConfig{
			DataDir:        dataDir,
			Username:       saved.Username,
			Password:       saved.Password,
			AgentToken:     saved.AgentToken,
			ExeDir:         filepath.Dir(executable),
			StartProcesses: true,
		})
		if err != nil {
			return fmt.Errorf("start standalone mode: %w", err)
		}
		defer func() {
			if closeErr := runtime.Close(); closeErr != nil {
				returnErr = errors.Join(returnErr, fmt.Errorf("shut down standalone mode: %w", closeErr))
			}
		}()
		client = runtime.client
		live = runtime.events
	}

	switch options.command {
	case "status":
		err = runStatus(ctx, client, saved.Username, options.limit)
	case "alerts":
		err = runAlerts(ctx, client, options.limit)
	default:
		err = runTUI(ctx, client, saved.Username, options.limit, live)
	}
	return err
}

func parseArgs(args []string) (cliOptions, error) {
	options := cliOptions{baseURL: defaultBaseURL, command: "tui", limit: 300}
	setCommand := func(command string) error {
		if options.commandSet {
			return fmt.Errorf("multiple commands specified")
		}
		options.command = command
		options.commandSet = true
		return nil
	}
	setLimit := func(raw string) error {
		value, err := strconv.Atoi(raw)
		if err != nil || value <= 0 {
			return fmt.Errorf("invalid limit %q", raw)
		}
		if value > 1000 {
			value = 1000
		}
		options.limit = value
		return nil
	}

	for index := 0; index < len(args); index++ {
		arg := args[index]
		switch {
		case arg == "-h" || arg == "--help" || arg == "help":
			options.help = true
		case arg == "status" || arg == "alerts" || arg == "tui":
			if err := setCommand(arg); err != nil {
				return options, err
			}
		case arg == "--base-url" || arg == "--url":
			if index+1 >= len(args) {
				return options, fmt.Errorf("%s requires a value", arg)
			}
			index++
			options.baseURL = args[index]
		case strings.HasPrefix(arg, "--base-url="):
			options.baseURL = strings.TrimPrefix(arg, "--base-url=")
		case strings.HasPrefix(arg, "--url="):
			options.baseURL = strings.TrimPrefix(arg, "--url=")
		case arg == "--limit":
			if index+1 >= len(args) {
				return options, fmt.Errorf("--limit requires a value")
			}
			index++
			if err := setLimit(args[index]); err != nil {
				return options, err
			}
		case strings.HasPrefix(arg, "--limit="):
			if err := setLimit(strings.TrimPrefix(arg, "--limit=")); err != nil {
				return options, err
			}
		default:
			return options, fmt.Errorf("unknown argument %q", arg)
		}
	}
	if strings.TrimSpace(options.baseURL) == "" {
		return options, fmt.Errorf("base URL cannot be empty")
	}
	normalized, err := normalizeBaseURL(options.baseURL)
	if err != nil {
		return options, err
	}
	options.baseURL = normalized
	return options, nil
}

func printUsage(writer io.Writer) {
	fmt.Fprintln(writer, "Sentinel Monitor terminal client")
	fmt.Fprintln(writer)
	fmt.Fprintln(writer, "Usage:")
	fmt.Fprintln(writer, "  sentinel-cli [tui] [--base-url URL] [--limit N]")
	fmt.Fprintln(writer, "  sentinel-cli status [--base-url URL] [--limit N]")
	fmt.Fprintln(writer, "  sentinel-cli alerts [--base-url URL] [--limit N]")
	fmt.Fprintln(writer, "  sentinel-cli --help")
	fmt.Fprintln(writer)
	fmt.Fprintln(writer, "Commands:")
	fmt.Fprintln(writer, "  tui      Interactive full-screen terminal UI (default)")
	fmt.Fprintln(writer, "  status   One-shot monitor, plugin, whitelist and approval summary")
	fmt.Fprintln(writer, "  alerts   One-shot history and live security event list")
	fmt.Fprintln(writer)
	fmt.Fprintln(writer, "Credential hints come from the DPAPI-protected launcher config in")
	fmt.Fprintln(writer, "%LOCALAPPDATA%\\SentinelEDR\\config.dat, and credentials are verified at")
	fmt.Fprintln(writer, "the terminal. The local CA certificate is read from")
	fmt.Fprintln(writer, "%LOCALAPPDATA%\\KasaLocalCA\\root.cer.")
	fmt.Fprintln(writer, "If the monitor service is running, it connects over HTTPS; otherwise it starts")
	fmt.Fprintln(writer, "a local standalone runtime with the agent and plugins until you quit.")
	fmt.Fprintln(writer)
	fmt.Fprintln(writer, "Options:")
	fmt.Fprintln(writer, "  --base-url URL   Monitor service URL (default https://localhost:8080)")
	fmt.Fprintln(writer, "  --limit N        History/event query limit (default 300, maximum 1000)")
	fmt.Fprintln(writer, "  -h, --help       Show this help")
	fmt.Fprintln(writer)
	fmt.Fprintln(writer, "TUI keys: 1-4 or Tab switch tabs, Up/Down move, PgUp/PgDn page, / filter,")
	fmt.Fprintln(writer, "r refresh, ? help, q quit. Processes: K terminate, S suspend, U resume,")
	fmt.Fprintln(writer, "X quarantine. Defense: A allow, D deny, W whitelist, K terminate.")
	fmt.Fprintln(writer, "Plugins: Up/Down select plugin, [ ] or Left/Right choose action, Enter run.")
}

func fetchRefreshData(ctx context.Context, client *apiClient, limit int) (refreshData, error) {
	var data refreshData
	var mu sync.Mutex
	var wg sync.WaitGroup
	var firstErr error
	recordError := func(err error) {
		mu.Lock()
		if firstErr == nil {
			firstErr = err
		}
		mu.Unlock()
	}
	run := func(name string, load func() error) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := load(); err != nil {
				recordError(fmt.Errorf("%s: %w", name, err))
			}
		}()
	}
	run("history", func() error {
		value, err := client.History(ctx, limit)
		if err != nil {
			return err
		}
		mu.Lock()
		data.history = value
		mu.Unlock()
		return nil
	})
	run("security events", func() error {
		value, err := client.SecurityEvents(ctx, limit)
		if err != nil {
			return err
		}
		mu.Lock()
		data.events = value
		mu.Unlock()
		return nil
	})
	run("plugins", func() error {
		value, err := client.Plugins(ctx)
		if err != nil {
			return err
		}
		mu.Lock()
		data.plugins = value
		mu.Unlock()
		return nil
	})
	run("whitelist", func() error {
		value, err := client.Whitelist(ctx)
		if err != nil {
			return err
		}
		mu.Lock()
		data.whitelist = value
		mu.Unlock()
		return nil
	})
	run("capabilities", func() error {
		value, err := client.Capabilities(ctx)
		if err != nil {
			return err
		}
		mu.Lock()
		data.capabilities = value
		mu.Unlock()
		return nil
	})
	wg.Wait()
	if firstErr != nil {
		return refreshData{}, firstErr
	}
	return data, nil
}

func connectionModeLabel(standalone bool) string {
	if standalone {
		return "STANDALONE"
	}
	return "REMOTE"
}

func runStatus(ctx context.Context, client *apiClient, username string, limit int) error {
	data, err := fetchRefreshData(ctx, client, limit)
	if err != nil {
		return err
	}
	m := newModel(username)
	m.now = time.Now()
	m.ApplyRefresh(data)
	pending := m.pendingApprovals()
	plugins := m.pluginList()
	alerts := m.alertItems()
	online := 0
	for _, plugin := range plugins {
		if plugin.Status == contract.PluginStatusOnline {
			online++
		}
	}

	fmt.Println("Sentinel Monitor Status")
	fmt.Println("-----------------------")
	fmt.Printf("User:               %s\n", sanitizeText(username))
	fmt.Printf("Mode:               %s\n", connectionModeLabel(client.standalone))
	fmt.Printf("Service:            %s\n", sanitizeText(client.baseURL))
	fmt.Printf("Capabilities:       termination=%s control=%s security_events=%s whitelist=%s plugins=%s\n",
		yesNo(data.capabilities.ProcessTermination),
		yesNo(data.capabilities.ProcessControl),
		yesNo(data.capabilities.SecurityEvents),
		yesNo(data.capabilities.Whitelist),
		yesNo(data.capabilities.Plugins))
	fmt.Printf("Pending approvals:  %d\n", len(pending))
	fmt.Printf("Whitelist entries:  %d\n", len(data.whitelist))
	fmt.Printf("Plugins:            %d online / %d total\n", online, len(plugins))
	for _, plugin := range plugins {
		lastSeen := "never"
		if !plugin.LastSeen.IsZero() {
			lastSeen = formatDateTime(plugin.LastSeen) + " (" + formatAge(m.now, plugin.LastSeen) + ")"
		}
		version := strings.TrimSpace(plugin.Version)
		if version == "" {
			version = "-"
		}
		fmt.Printf("  - %s [%s] version %s  last seen %s\n",
			sanitizeText(pluginDisplayName(plugin)),
			sanitizeText(fallbackText(plugin.Status, contract.PluginStatusOffline)),
			sanitizeText(version), lastSeen)
	}
	fmt.Printf("Alerts:             %d combined (%d history, %d security events)\n",
		len(alerts), len(data.history.Alerts), len(data.events))
	if len(pending) > 0 {
		fmt.Println("Pending execution approvals:")
		for index, approval := range pending {
			if index >= 10 {
				fmt.Printf("  ... and %d more\n", len(pending)-10)
				break
			}
			fmt.Printf("  - %s PID %d %s  [%s]\n",
				sanitizeText(fallbackText(approval.ProcessName, "-")),
				approval.PID,
				sanitizeText(fallbackText(approval.Title, approval.EventType)),
				sanitizeText(approval.ApprovalID))
		}
	}
	return nil
}

func runAlerts(ctx context.Context, client *apiClient, limit int) error {
	history, err := client.History(ctx, limit)
	if err != nil {
		return fmt.Errorf("load history alerts: %w", err)
	}
	events, err := client.SecurityEvents(ctx, limit)
	if err != nil {
		return fmt.Errorf("load security events: %w", err)
	}
	m := newModel("")
	m.now = time.Now()
	m.ApplyRefresh(refreshData{history: history, events: events})
	items := m.alertItems()
	if len(items) == 0 {
		fmt.Println("No alerts found.")
		return nil
	}
	fmt.Printf("%-19s  %-8s  %-7s  %-20s  %s\n", "TIME", "SEVERITY", "PID", "APP", "TITLE")
	for _, item := range items {
		fmt.Printf("%-19s  %-8s  %-7d  %-20s  %s\n",
			formatDateTime(item.occurredAt),
			severityLabel(item.severity),
			item.pid,
			truncateText(item.appName, 20),
			truncateText(item.title, 80))
		message := strings.TrimSpace(sanitizeText(item.message))
		if message != "" && message != item.title {
			fmt.Printf("    %s\n", truncateText(message, 110))
		}
	}
	return nil
}

func yesNo(value bool) string {
	if value {
		return "yes"
	}
	return "no"
}

func runTUI(ctx context.Context, client *apiClient, username string, limit int, live <-chan []byte) error {
	term, err := openTerminal()
	if err != nil {
		return err
	}
	defer term.close()

	tuiCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	m := newModel(username)
	m.mode = connectionModeLabel(client.standalone)
	statusCh := make(chan wsStatus, 8)
	eventCh := make(chan wsEvent, 256)
	keys := startKeyReader(tuiCtx)
	if live != nil {
		go runInMemoryFeed(tuiCtx, live, statusCh, eventCh)
	} else {
		go runWebSocketLoop(tuiCtx, client, statusCh, eventCh)
	}

	refreshCh := make(chan refreshResult, 4)
	commandCh := make(chan uiCommand, 32)
	commandResultCh := make(chan commandResult, 32)
	refreshInFlight := false
	refreshPending := false

	startRefresh := func(manual bool) {
		if refreshInFlight {
			refreshPending = true
			if manual {
				m.setToast("Refresh already in progress.", "info")
			}
			return
		}
		refreshInFlight = true
		go func() {
			data, loadErr := fetchRefreshData(tuiCtx, client, limit)
			select {
			case refreshCh <- refreshResult{data: data, err: loadErr}:
			case <-tuiCtx.Done():
			}
		}()
	}
	go func() {
		for {
			select {
			case <-tuiCtx.Done():
				return
			case command := <-commandCh:
				var result commandResult
				result.command = command
				operationCtx, cancelOperation := context.WithTimeout(tuiCtx, 15*time.Second)
				switch command.kind {
				case cmdControl:
					result.err = client.ControlProcess(operationCtx, command.control)
				case cmdPlugin:
					result.response, result.err = client.PluginAction(operationCtx, command.pluginID, command.actionID)
				}
				cancelOperation()
				if tuiCtx.Err() != nil {
					return
				}
				select {
				case commandResultCh <- result:
				case <-tuiCtx.Done():
					return
				}
			}
		}
	}()

	startRefresh(false)
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	width, height := term.size()
	dirty := true
	render := func() {
		if !dirty {
			return
		}
		_, _ = os.Stdout.WriteString(renderScreen(m, width, height))
		dirty = false
	}

	for {
		render()
		select {
		case <-tuiCtx.Done():
			return nil
		case key, ok := <-keys:
			if !ok {
				return nil
			}
			quit, command := m.HandleKey(key)
			if quit {
				return nil
			}
			dirty = true
			if command != nil {
				if command.kind == cmdRefresh {
					startRefresh(true)
				} else {
					select {
					case commandCh <- *command:
					case <-tuiCtx.Done():
						return nil
					}
				}
			}
		case status, ok := <-statusCh:
			if !ok {
				statusCh = nil
				continue
			}
			m.connected = status.connected
			m.wsMessage = status.message
			dirty = true
		case event := <-eventCh:
			m.Tick(time.Now())
			m.HandleWSEvent(event)
			if event.kind == wsRefreshNeeded {
				startRefresh(false)
			}
			dirty = true
		case result := <-refreshCh:
			refreshInFlight = false
			m.Tick(time.Now())
			if result.err != nil {
				if tuiCtx.Err() == nil {
					m.setToast("Refresh failed: "+result.err.Error(), "error")
				}
			} else {
				m.ApplyRefresh(result.data)
			}
			if refreshPending {
				refreshPending = false
				startRefresh(false)
			}
			dirty = true
		case result := <-commandResultCh:
			m.Tick(time.Now())
			m.HandleCommandResult(result.command, result.err, result.response)
			dirty = true
		case <-ticker.C:
			m.Tick(time.Now())
			newWidth, newHeight := term.size()
			if newWidth != width || newHeight != height {
				width, height = newWidth, newHeight
			}
			dirty = true
		}
	}
}
