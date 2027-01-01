package main

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

const standaloneTestMetric = `{"timestamp":"2026-12-07T10:43:00Z","pid":4242,"app_name":"standalone.exe","cpu_percent":2,"ram_mb":4,"system_cpu_percent":22.5,"system_ram_mb":16384,"system_disk_percent":45.5,"system_disk_read_bytes_per_sec":0,"system_disk_write_bytes_per_sec":0,"cpu_temperature_c":null,"remote_ips":[],"remote_endpoints":[],"bytes_sent":3,"bytes_recv":5,"disk_read_bytes_per_sec":0,"disk_write_bytes_per_sec":0}`

func TestStandaloneRuntimeServesAPIAndStreamsMetrics(t *testing.T) {
	runtime, err := startStandalone(standaloneConfig{
		DataDir:     t.TempDir(),
		Username:    "admin",
		Password:    "test-password-123",
		MetricsAddr: "127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("startStandalone error: %v", err)
	}
	t.Cleanup(func() { _ = runtime.Close() })

	if !runtime.client.standalone {
		t.Fatal("standalone client should be marked standalone")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	if _, err := runtime.client.History(ctx, 10); err != nil {
		t.Fatalf("local API history error: %v", err)
	}

	var events struct {
		Events []eventRecord `json:"events"`
	}
	if err := runtime.client.doJSON(ctx, http.MethodGet, "/api/events?limit=5", nil, &events); err != nil {
		t.Fatalf("local /api/events alias error: %v", err)
	}

	rootRequest, err := http.NewRequestWithContext(ctx, http.MethodGet, runtime.client.baseURL+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	rootResponse, err := runtime.client.httpClient.Do(rootRequest)
	if err != nil {
		t.Fatalf("local root request error: %v", err)
	}
	_ = rootResponse.Body.Close()
	if rootResponse.StatusCode != http.StatusNotFound {
		t.Fatalf("local root status = %d, want %d", rootResponse.StatusCode, http.StatusNotFound)
	}

	metricRequest, err := http.NewRequestWithContext(ctx, http.MethodPost,
		runtime.client.baseURL+"/api/metrics", strings.NewReader(standaloneTestMetric))
	if err != nil {
		t.Fatal(err)
	}
	metricRequest.Header.Set("Content-Type", "application/json")
	metricResponse, err := runtime.client.httpClient.Do(metricRequest)
	if err != nil {
		t.Fatalf("local metric request error: %v", err)
	}
	_ = metricResponse.Body.Close()
	if metricResponse.StatusCode != http.StatusAccepted {
		t.Fatalf("local metric status = %d, want %d", metricResponse.StatusCode, http.StatusAccepted)
	}

	deadline := time.After(2 * time.Second)
	for {
		select {
		case payload, ok := <-runtime.events:
			if !ok {
				t.Fatal("event stream closed before metric arrived")
			}
			event, parsed := parseWSMessage(payload)
			if !parsed || event.kind != wsMetric {
				continue
			}
			if event.metric.PID != 4242 || event.metric.AppName != "standalone.exe" {
				t.Fatalf("unexpected metric event: %+v", event.metric)
			}
			goto metricReceived
		case <-deadline:
			t.Fatal("timed out waiting for metric event")
		}
	}

metricReceived:
	if err := runtime.Close(); err != nil {
		t.Fatalf("standalone Close error: %v", err)
	}
	if err := runtime.Close(); err != nil {
		t.Fatalf("second standalone Close error: %v", err)
	}

	closeDeadline := time.After(2 * time.Second)
	for {
		select {
		case _, ok := <-runtime.events:
			if !ok {
				goto eventsClosed
			}
		case <-closeDeadline:
			t.Fatal("timed out waiting for event stream closure")
		}
	}

eventsClosed:
	closedContext, cancelClosed := context.WithTimeout(context.Background(), time.Second)
	defer cancelClosed()
	if _, err := runtime.client.History(closedContext, 10); err == nil {
		t.Fatal("local API remained reachable after standalone Close")
	}
}

func TestInMemoryFeedForwardsParsedEvents(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	source := make(chan []byte, 1)
	statuses := make(chan wsStatus, 4)
	events := make(chan wsEvent, 4)
	go runInMemoryFeed(ctx, source, statuses, events)

	select {
	case status := <-statuses:
		if !status.connected {
			t.Fatalf("initial feed status = %+v, want connected", status)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for initial feed status")
	}

	source <- []byte(standaloneTestMetric)
	select {
	case event := <-events:
		if event.kind != wsMetric || event.metric.PID != 4242 {
			t.Fatalf("feed event = %+v, want metric for PI 4242", event)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for in-memory event")
	}

	source <- []byte(fmt.Sprintf(`{"type":"unknown","pid":%d}`, 1))
	close(source)
	select {
	case status := <-statuses:
		if status.connected {
			t.Fatalf("closed feed status = %+v, want disconnected", status)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for disconnected feed status")
	}
}
