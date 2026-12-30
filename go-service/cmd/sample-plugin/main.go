package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

const (
	pluginID              = "sample-drive"
	pluginName            = "Drive Health"
	pluginVersion         = "1.0.0"
	coreRequestTimeout    = 5 * time.Second
	registerRetryInterval = 2 * time.Second
	heartbeatInterval     = 10 * time.Second
	dataInterval          = 5 * time.Second
)

var (
	kernel32                  = syscall.NewLazyDLL("kernel32.dll")
	procGetLogicalDrives      = kernel32.NewProc("GetLogicalDrives")
	procGetDiskFreeSpaceExW   = kernel32.NewProc("GetDiskFreeSpaceExW")
	procGetVolumeInformationW = kernel32.NewProc("GetVolumeInformationW")
	registered                atomic.Bool
)

type pluginConfig struct {
	coreURL    string
	token      string
	port       int
	controlURL string
}

type localizedText struct {
	En string `json:"en"`
	Tr string `json:"tr"`
}

type pluginRegisterRequest struct {
	ID         string         `json:"id"`
	Name       string         `json:"name"`
	Version    string         `json:"version"`
	ControlURL string         `json:"control_url"`
	UI         pluginUISchema `json:"ui"`
}

type pluginUISchema struct {
	TabTitle localizedText  `json:"tab_title"`
	Icon     string         `json:"icon"`
	Cards    []pluginCard   `json:"cards"`
	Table    pluginTable    `json:"table"`
	Actions  []pluginAction `json:"actions"`
}

type pluginCard struct {
	ID    string        `json:"id"`
	Label localizedText `json:"label"`
	Unit  string        `json:"unit,omitempty"`
	Icon  string        `json:"icon,omitempty"`
}

type pluginTable struct {
	Title      localizedText       `json:"title"`
	Searchable bool                `json:"searchable"`
	Columns    []pluginTableColumn `json:"columns"`
	Filters    []string            `json:"filters"`
}

type pluginTableColumn struct {
	Key   string        `json:"key"`
	Label localizedText `json:"label"`
}

type pluginAction struct {
	ID      string         `json:"id"`
	Label   localizedText  `json:"label"`
	Style   string         `json:"style,omitempty"`
	Confirm *localizedText `json:"confirm,omitempty"`
}

type pluginDataPayload struct {
	PluginID  string           `json:"plugin_id"`
	Timestamp string           `json:"timestamp"`
	Cards     map[string]any   `json:"cards"`
	Rows      []map[string]any `json:"rows"`
}

type heartbeatPayload struct {
	PluginID string `json:"plugin_id"`
}

type diskRow struct {
	volume      string
	totalGB     float64
	freeGB      float64
	usedPercent float64
	status      string
}

func main() {
	cfg, err := loadConfig()
	if err != nil {
		log.Fatalf("configuration error: %v", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	client := &http.Client{Timeout: coreRequestTimeout}
	server := &http.Server{Addr: cfg.controlURLHostPort(), Handler: actionHandler(cfg, client)}
	serverErrors := make(chan error, 1)
	go func() {
		serverErrors <- server.ListenAndServe()
	}()
	defer func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdownCtx)
	}()

	for !registered.Load() {
		if err := register(ctx, client, cfg); err != nil {
			log.Printf("register failed, retrying in %s: %v", registerRetryInterval, err)
			select {
			case <-ctx.Done():
				return
			case err := <-serverErrors:
				log.Fatalf("action server stopped: %v", err)
			case <-time.After(registerRetryInterval):
			}
			continue
		}
		log.Printf("registered with %s as %s on %s", cfg.coreURL, pluginID, cfg.controlURL)
	}

	heartbeatTicker := time.NewTicker(heartbeatInterval)
	defer heartbeatTicker.Stop()
	dataTicker := time.NewTicker(dataInterval)
	defer dataTicker.Stop()
	if err := publishData(ctx, client, cfg); err != nil {
		log.Printf("initial data publish failed: %v", err)
	}

	for {
		select {
		case <-ctx.Done():
			log.Printf("shutting down")
			return
		case err := <-serverErrors:
			log.Fatalf("action server stopped: %v", err)
		case <-heartbeatTicker.C:
			if err := sendHeartbeat(ctx, client, cfg); err != nil {
				log.Printf("heartbeat failed: %v", err)
			}
		case <-dataTicker.C:
			if !registered.Load() {
				if err := register(ctx, client, cfg); err != nil {
					log.Printf("re-register failed: %v", err)
					continue
				}
			}
			if err := publishData(ctx, client, cfg); err != nil {
				log.Printf("data publish failed: %v", err)
			}
		}
	}
}

func loadConfig() (pluginConfig, error) {
	coreURL := strings.TrimRight(strings.TrimSpace(os.Getenv("SENTINEL_CORE_URL")), "/")
	if coreURL == "" {
		coreURL = "http://127.0.0.1:8081"
	}
	token := strings.TrimSpace(os.Getenv("SENTINEL_AGENT_TOKEN"))
	if token == "" {
		return pluginConfig{}, errors.New("SENTINEL_AGENT_TOKEN is required")
	}
	port := 9101
	if raw := strings.TrimSpace(os.Getenv("SENTINEL_PLUGIN_PORT")); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > 65535 {
			return pluginConfig{}, fmt.Errorf("SENTINEL_PLUGIN_PORT is invalid: %q", raw)
		}
		port = parsed
	}
	return pluginConfig{
		coreURL:    coreURL,
		token:      token,
		port:       port,
		controlURL: fmt.Sprintf("http://127.0.0.1:%d", port),
	}, nil
}

func (cfg pluginConfig) controlURLHostPort() string {
	return fmt.Sprintf("127.0.0.1:%d", cfg.port)
}

func buildPluginUI() pluginUISchema {
	return pluginUISchema{
		TabTitle: localizedText{En: "Drive Health", Tr: "Disk Sağlığı"},
		Icon:     "◈",
		Cards: []pluginCard{
			{ID: "free_gb", Label: localizedText{En: "Free Space", Tr: "Boş Alan"}, Unit: "GB", Icon: "▤"},
			{ID: "used_percent", Label: localizedText{En: "Used Space", Tr: "Kullanılan Alan"}, Unit: "%", Icon: "◔"},
			{ID: "volumes", Label: localizedText{En: "Volumes", Tr: "Birimler"}, Icon: "▦"},
		},
		Table: pluginTable{
			Title:      localizedText{En: "Volumes", Tr: "Birimler"},
			Searchable: true,
			Columns: []pluginTableColumn{
				{Key: "volume", Label: localizedText{En: "Volume", Tr: "Birim"}},
				{Key: "total_gb", Label: localizedText{En: "Total (GB)", Tr: "Toplam (GB)"}},
				{Key: "free_gb", Label: localizedText{En: "Free (GB)", Tr: "Boş (GB)"}},
				{Key: "used_percent", Label: localizedText{En: "Used (%)", Tr: "Kullanım (%)"}},
				{Key: "status", Label: localizedText{En: "Status", Tr: "Durum"}},
			},
			Filters: []string{"status"},
		},
		Actions: []pluginAction{
			{ID: "refresh", Label: localizedText{En: "Refresh", Tr: "Yenile"}, Style: "secondary"},
			{
				ID:      "run_scan",
				Label:   localizedText{En: "Run scan", Tr: "Tarama çalıştır"},
				Style:   "primary",
				Confirm: &localizedText{En: "Run a health scan on all local volumes?", Tr: "Tüm yerel birimlerde sağlık taraması çalıştırılsın mı?"},
			},
		},
	}
}

func register(ctx context.Context, client *http.Client, cfg pluginConfig) error {
	request := pluginRegisterRequest{
		ID:         pluginID,
		Name:       pluginName,
		Version:    pluginVersion,
		ControlURL: cfg.controlURL,
		UI:         buildPluginUI(),
	}
	status, body, err := postJSON(ctx, client, cfg, "/api/plugins/register", request)
	if err != nil {
		return err
	}
	if status != http.StatusCreated && status != http.StatusOK {
		return fmt.Errorf("core returned HTTP %d: %s", status, strings.TrimSpace(string(body)))
	}
	registered.Store(true)
	return nil
}

func sendHeartbeat(ctx context.Context, client *http.Client, cfg pluginConfig) error {
	status, body, err := postJSON(ctx, client, cfg, "/api/plugins/heartbeat", heartbeatPayload{PluginID: pluginID})
	if err != nil {
		return err
	}
	if status == http.StatusNotFound || status == http.StatusUnauthorized {
		registered.Store(false)
	}
	if status != http.StatusOK {
		return fmt.Errorf("core returned HTTP %d: %s", status, strings.TrimSpace(string(body)))
	}
	return nil
}

func publishData(ctx context.Context, client *http.Client, cfg pluginConfig) error {
	payload := collectSnapshot()
	status, body, err := postJSON(ctx, client, cfg, "/api/plugins/data", payload)
	if err != nil {
		return err
	}
	if status == http.StatusNotFound || status == http.StatusUnauthorized {
		registered.Store(false)
	}
	if status != http.StatusAccepted {
		return fmt.Errorf("core returned HTTP %d: %s", status, strings.TrimSpace(string(body)))
	}
	return nil
}

func postJSON(ctx context.Context, client *http.Client, cfg pluginConfig, path string, payload any) (int, []byte, error) {
	encoded, err := json.Marshal(payload)
	if err != nil {
		return 0, nil, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.coreURL+path, bytes.NewReader(encoded))
	if err != nil {
		return 0, nil, err
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-Sentinel-Token", cfg.token)
	response, err := client.Do(request)
	if err != nil {
		return 0, nil, err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, 64*1024))
	if err != nil {
		return 0, nil, err
	}
	return response.StatusCode, body, nil
}

func collectSnapshot() pluginDataPayload {
	rows := collectDiskRows()
	payload := pluginDataPayload{
		PluginID:  pluginID,
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		Cards:     map[string]any{},
		Rows:      make([]map[string]any, 0, len(rows)),
	}
	var totalBytes uint64
	var freeBytes uint64
	for _, row := range rows {
		totalBytes += uint64(math.Round(row.totalGB * 1024 * 1024 * 1024))
		freeBytes += uint64(math.Round(row.freeGB * 1024 * 1024 * 1024))
		payload.Rows = append(payload.Rows, map[string]any{
			"volume":       row.volume,
			"total_gb":     row.totalGB,
			"free_gb":      row.freeGB,
			"used_percent": row.usedPercent,
			"status":       row.status,
		})
	}
	payload.Cards["free_gb"] = roundTo(float64(freeBytes)/(1024*1024*1024), 2)
	if totalBytes > 0 {
		payload.Cards["used_percent"] = roundTo(float64(totalBytes-freeBytes)*100/float64(totalBytes), 1)
	} else {
		payload.Cards["used_percent"] = 0.0
	}
	payload.Cards["volumes"] = len(rows)
	return payload
}

func collectDiskRows() []diskRow {
	var rows []diskRow
	for _, root := range logicalDrives() {
		free, total, err := diskFreeSpace(root)
		if err != nil || total == 0 {
			continue
		}
		usedPercent := roundTo(float64(total-free)*100/float64(total), 1)
		status := "ok"
		if usedPercent >= 90 {
			status = "warning"
		}
		label, _ := volumeLabel(root)
		volume := strings.TrimSuffix(root, `\`)
		if label != "" {
			volume = volume + " (" + label + ")"
		}
		rows = append(rows, diskRow{
			volume:      volume,
			totalGB:     roundTo(float64(total)/(1024*1024*1024), 2),
			freeGB:      roundTo(float64(free)/(1024*1024*1024), 2),
			usedPercent: usedPercent,
			status:      status,
		})
	}
	return rows
}

func roundTo(value float64, digits int) float64 {
	scale := math.Pow(10, float64(digits))
	return math.Round(value*scale) / scale
}

func logicalDrives() []string {
	mask, _, _ := procGetLogicalDrives.Call()
	var roots []string
	for index := 0; index < 26; index++ {
		if mask&(1<<uint(index)) == 0 {
			continue
		}
		roots = append(roots, fmt.Sprintf("%c:\\", 'A'+index))
	}
	return roots
}

func diskFreeSpace(root string) (uint64, uint64, error) {
	path, err := syscall.UTF16PtrFromString(root)
	if err != nil {
		return 0, 0, err
	}
	var freeAvailable, totalBytes, totalFree uint64
	result, _, callErr := procGetDiskFreeSpaceExW.Call(
		uintptr(unsafe.Pointer(path)),
		uintptr(unsafe.Pointer(&freeAvailable)),
		uintptr(unsafe.Pointer(&totalBytes)),
		uintptr(unsafe.Pointer(&totalFree)),
	)
	if result == 0 {
		return 0, 0, callErr
	}
	return freeAvailable, totalBytes, nil
}

func volumeLabel(root string) (string, error) {
	path, err := syscall.UTF16PtrFromString(root)
	if err != nil {
		return "", err
	}
	buffer := make([]uint16, 261)
	result, _, callErr := procGetVolumeInformationW.Call(
		uintptr(unsafe.Pointer(path)),
		uintptr(unsafe.Pointer(&buffer[0])),
		uintptr(len(buffer)),
		0, 0, 0, 0, 0,
	)
	if result == 0 {
		return "", callErr
	}
	return syscall.UTF16ToString(buffer), nil
}

func actionHandler(cfg pluginConfig, client *http.Client) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/action/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		if r.Header.Get("X-Sentinel-Token") != cfg.token {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "invalid token"})
			return
		}
		actionID := strings.TrimPrefix(r.URL.Path, "/action/")
		if actionID == "" || strings.Contains(actionID, "/") {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "unknown action"})
			return
		}
		switch actionID {
		case "refresh":
			if err := publishData(r.Context(), client, cfg); err != nil {
				log.Printf("refresh publish failed: %v", err)
			}
			writeJSON(w, http.StatusOK, map[string]any{"refresh": "triggered"})
		case "run_scan":
			rows := collectDiskRows()
			warning := 0
			for _, row := range rows {
				if row.status != "ok" {
					warning++
				}
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"scanned_volumes": len(rows),
				"warnings":        warning,
				"message":         "Drive health scan completed",
			})
		default:
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "unknown action"})
		}
	})
	return mux
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
