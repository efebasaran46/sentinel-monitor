package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"supheli-aktivite-araci/go-service/internal/aggregator"
	"supheli-aktivite-araci/go-service/internal/analyzer"
	"supheli-aktivite-araci/go-service/internal/auth"
	"supheli-aktivite-araci/go-service/internal/httpapi"
	"supheli-aktivite-araci/go-service/internal/store"
)

const agentAlertURL = "http://127.0.0.1:9090/alert"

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

	logger := log.New(os.Stdout, "monitor: ", log.LstdFlags|log.LUTC)
	logger.Printf("starting with address=%s database=%s tls=%t",
		cfg.address, cfg.databasePath, cfg.tlsCert != "")
	if cfg.tlsCert == "" && !isLoopbackBind(cfg.address) {
		logger.Print("WARNING: LAN access is using plain HTTP; configure MONITOR_TLS_CERT and MONITOR_TLS_KEY to protect credentials and session cookies in transit")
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

	sessions := auth.NewManager(cfg.username, cfg.password, 8*time.Hour)
	api := httpapi.New(
		database,
		aggregator.New(),
		analyzer.New(cfg.alertConfig),
		sessions,
		httpapi.Options{
			AgentAlertURL: agentAlertURL,
			SecureCookie:  cfg.tlsCert != "",
			Logger:        logger,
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
	if cfg.tlsCert != "" {
		server.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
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

	serverErrors := make(chan error, 1)
	go func() {
		var serveErr error
		if cfg.tlsCert == "" {
			serveErr = server.ListenAndServe()
		} else {
			serveErr = server.ListenAndServeTLS(cfg.tlsCert, cfg.tlsKey)
		}
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			serverErrors <- serveErr
		}
	}()

	var serverErr error
	select {
	case <-signalContext.Done():
		logger.Print("shutdown requested")
	case serverErr = <-serverErrors:
	}

	shutdownContext, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
	shutdownErr := server.Shutdown(shutdownContext)
	shutdownCancel()
	cancel()
	<-backgroundDone

	if serverErr != nil {
		return fmt.Errorf("HTTP server: %w", serverErr)
	}
	if shutdownErr != nil {
		return fmt.Errorf("shutdown HTTP server: %w", shutdownErr)
	}
	return nil
}

func isLoopbackBind(address string) bool {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return false
	}
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
