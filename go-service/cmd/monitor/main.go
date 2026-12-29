package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"supheli-aktivite-araci/go-service/internal/aggregator"
	"supheli-aktivite-araci/go-service/internal/analyzer"
	"supheli-aktivite-araci/go-service/internal/auth"
	"supheli-aktivite-araci/go-service/internal/httpapi"
	"supheli-aktivite-araci/go-service/internal/store"
	"supheli-aktivite-araci/go-service/internal/threatintel"
)

const (
	agentAlertURL     = "http://127.0.0.1:9090/alert"
	agentTerminateURL = "http://127.0.0.1:9090/terminate"
	agentControlURL   = "http://127.0.0.1:9090/control"
	agentBlacklistURL = "http://127.0.0.1:9090/blacklist"
	agentMetricsAddr  = "127.0.0.1:8081"
)

func main() {
	if err := run(); err != nil {
		log.Printf("Go service stopped: %v", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	if err := cfg.validate(); err != nil {
		return err
	}
	_, connectPort, err := net.SplitHostPort(cfg.address)
	if err != nil {
		return fmt.Errorf("parse MONITOR_ADDR: %w", err)
	}
	logger := log.New(os.Stdout, "monitor: ", log.LstdFlags|log.LUTC)
	logger.Printf("starting HTTPS monitor server with address=%s database=%s retention_days=%d",
		cfg.address, cfg.databasePath, cfg.retentionDays)
	if cfg.agentToken == "" {
		logger.Print("NOTICE: process termination is disabled; set SENTINEL_AGENT_TOKEN to the same 64-character hex token in both services")
	}

	database, err := store.Open(cfg.databasePath)
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer func() {
		if err := database.Close(); err != nil {
			logger.Printf("close SQLite database: %v", err)
		}
	}()

	intelIPs := make([]string, 0, len(cfg.alertConfig.BlockedIPs))
	for _, address := range cfg.alertConfig.BlockedIPs {
		intelIPs = append(intelIPs, address.String())
	}
	intel := threatintel.New(cfg.blockedDomains, intelIPs, cfg.alertConfig.BlockedPorts)
	cfg.alertConfig.ThreatIntel = intel

	sessions := auth.NewManager(cfg.username, cfg.password, 8*time.Hour)
	api := httpapi.New(
		database,
		aggregator.New(),
		analyzer.New(cfg.alertConfig),
		sessions,
		httpapi.Options{
			AgentAlertURL:     agentAlertURL,
			ProcessControlURL: agentTerminateURL,
			AgentControlURL:   agentControlURL,
			AgentBlacklistURL: agentBlacklistURL,
			AgentToken:        cfg.agentToken,
			HistoryRetention:  time.Duration(cfg.retentionDays) * 24 * time.Hour,
			ConnectPort:       connectPort,
			SecureCookie:      true,
			ThreatIntel:       intel,
			Logger:            logger,
		},
	)

	server := &http.Server{
		Addr:              cfg.address,
		Handler:           api.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 * 1024,
	}
	agentServer := &http.Server{
		Addr:              agentMetricsAddr,
		Handler:           api.AgentHandler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 * 1024,
	}

	signalContext, stopSignals := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSignals()
	runContext, cancel := context.WithCancel(context.Background())
	defer cancel()

	backgroundDone := make(chan struct{})
	go func() {
		api.RunBackground(runContext)
		close(backgroundDone)
	}()

	serverErrors := make(chan error, 2)
	go func() {
		serveErr := server.ListenAndServeTLS(cfg.tlsCertFile, cfg.tlsKeyFile)
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			serverErrors <- fmt.Errorf("HTTPS server: %w", serveErr)
		}
	}()
	go func() {
		serveErr := agentServer.ListenAndServe()
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			serverErrors <- fmt.Errorf("local metrics server: %w", serveErr)
		}
	}()

	var serverErr error
	select {
	case <-signalContext.Done():
		logger.Print("shutdown requested")
	case serverErr = <-serverErrors:
	}

	shutdownContext, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
	shutdownErr := errors.Join(server.Shutdown(shutdownContext), agentServer.Shutdown(shutdownContext))
	shutdownCancel()
	cancel()
	<-backgroundDone

	if serverErr != nil {
		return serverErr
	}
	if shutdownErr != nil {
		return fmt.Errorf("shutdown monitor server: %w", shutdownErr)
	}
	return nil
}
