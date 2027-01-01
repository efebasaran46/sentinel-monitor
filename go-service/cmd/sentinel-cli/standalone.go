package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"supheli-aktivite-araci/go-service/internal/aggregator"
	"supheli-aktivite-araci/go-service/internal/analyzer"
	"supheli-aktivite-araci/go-service/internal/auth"
	"supheli-aktivite-araci/go-service/internal/httpapi"
	"supheli-aktivite-araci/go-service/internal/store"
	"supheli-aktivite-araci/go-service/internal/threatintel"
)

const (
	standaloneMetricsAddr = "127.0.0.1:8081"
	standaloneAgentAddr   = "127.0.0.1:9090"
	standaloneAgentAlert  = "http://127.0.0.1:9090/alert"
	standaloneTerminate   = "http://127.0.0.1:9090/terminate"
	standaloneControl     = "http://127.0.0.1:9090/control"
	standaloneBlacklist   = "http://127.0.0.1:9090/blacklist"
)

type standaloneConfig struct {
	DataDir        string
	Username       string
	Password       string
	AgentToken     string
	ExeDir         string
	MetricsAddr    string
	StartProcesses bool
	Logger         *log.Logger
}

type standaloneRuntime struct {
	client      *apiClient
	events      <-chan []byte
	unsubscribe func()
	cancel      context.CancelFunc
	server      *http.Server
	database    *store.Store
	background  chan struct{}
	plugins     []*managedProcess
	agent       *managedProcess
	closeOnce   sync.Once
	closeErr    error
}

func startStandalone(cfg standaloneConfig) (_ *standaloneRuntime, err error) {
	if cfg.DataDir == "" {
		return nil, errors.New("standalone data directory is required")
	}
	if cfg.Username == "" || cfg.Password == "" {
		return nil, errors.New("standalone credentials are required")
	}
	if cfg.MetricsAddr == "" {
		cfg.MetricsAddr = standaloneMetricsAddr
	}
	logger := cfg.Logger
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, fmt.Errorf("create data directory: %w", err)
	}

	database, err := store.Open(filepath.Join(cfg.DataDir, "monitor.db"))
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	cleanupDatabase := true
	defer func() {
		if err != nil && cleanupDatabase {
			_ = database.Close()
		}
	}()

	intel := threatintel.New(nil, nil, nil)
	analyzerConfig := analyzer.Config{
		CPUThreshold:    85,
		UploadThreshold: 5 * 1024 * 1024,
		Cooldown:        time.Minute,
		ThreatIntel:     intel,
	}
	api := httpapi.New(
		database,
		aggregator.New(),
		analyzer.New(analyzerConfig),
		auth.NewManager(cfg.Username, cfg.Password, 8*time.Hour),
		httpapi.Options{
			AgentAlertURL:     standaloneAgentAlert,
			ProcessControlURL: standaloneTerminate,
			AgentControlURL:   standaloneControl,
			AgentBlacklistURL: standaloneBlacklist,
			AgentToken:        cfg.AgentToken,
			HistoryRetention:  90 * 24 * time.Hour,
			SecureCookie:      false,
			ThreatIntel:       intel,
			Logger:            logger,
		},
	)

	listener, err := net.Listen("tcp4", cfg.MetricsAddr)
	if err != nil {
		return nil, fmt.Errorf("listen on standalone metrics address %s: %w", cfg.MetricsAddr, err)
	}
	localURL := "http://" + listener.Addr().String()

	events, unsubscribe := api.Subscribe(512)
	runContext, cancel := context.WithCancel(context.Background())
	background := make(chan struct{})
	go func() {
		api.RunBackground(runContext)
		close(background)
	}()

	server := &http.Server{
		Handler:           api.RuntimeHandler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 * 1024,
	}
	serveErrors := make(chan error, 1)
	go func() {
		serveErr := server.Serve(listener)
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			serveErrors <- fmt.Errorf("local runtime server: %w", serveErr)
			cancel()
		}
	}()

	runtime := &standaloneRuntime{
		events:      events,
		unsubscribe: unsubscribe,
		cancel:      cancel,
		server:      server,
		database:    database,
		background:  background,
	}
	cleanupDatabase = false
	defer func() {
		if err != nil {
			_ = runtime.Close()
		}
	}()

	if cfg.StartProcesses {
		runtime.agent, err = startStandaloneAgent(cfg, logger)
		if err != nil {
			return nil, fmt.Errorf("start C++ agent: %w", err)
		}
		runtime.plugins = startStandalonePlugins(cfg, database, localURL, logger)
	}

	client, err := newAPIClient(localURL, nil)
	if err != nil {
		return nil, err
	}
	client.standalone = true
	loginContext, cancelLogin := context.WithTimeout(context.Background(), 10*time.Second)
	err = client.Login(loginContext, cfg.Username, cfg.Password)
	cancelLogin()
	if err != nil {
		return nil, fmt.Errorf("authenticate with local runtime: %w", err)
	}
	runtime.client = client

	select {
	case serveErr := <-serveErrors:
		return nil, serveErr
	default:
	}
	return runtime, nil
}

func (r *standaloneRuntime) Close() error {
	if r == nil {
		return nil
	}
	r.closeOnce.Do(func() {
		for _, plugin := range r.plugins {
			plugin.Stop()
		}
		if r.agent != nil {
			r.agent.Stop()
		}
		if r.cancel != nil {
			r.cancel()
		}
		var shutdownErr error
		if r.server != nil {
			shutdownContext, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			shutdownErr = r.server.Shutdown(shutdownContext)
			cancel()
			if shutdownErr != nil {
				_ = r.server.Close()
			}
			if errors.Is(shutdownErr, http.ErrServerClosed) {
				shutdownErr = nil
			}
		}
		if r.background != nil {
			<-r.background
		}
		if r.unsubscribe != nil {
			r.unsubscribe()
		}
		var closeErr error
		if r.database != nil {
			closeErr = r.database.Close()
		}
		r.closeErr = errors.Join(shutdownErr, closeErr)
	})
	return r.closeErr
}
