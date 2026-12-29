package aggregator

import (
	"fmt"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"supheli-aktivite-araci/go-service/internal/contract"
)

func TestMinuteAggregationAndDrain(t *testing.T) {
	a := New()
	firstTime := time.Date(2026, 12, 7, 10, 4, 10, 0, time.UTC)
	metrics := contract.ProcessMetrics{
		PID:                  9,
		AppName:              "app.exe",
		CPUPercent:           20,
		RAMMB:                30,
		BytesSent:            100,
		BytesRecv:            200,
		DiskReadBytesPerSec:  1000,
		DiskWriteBytesPerSec: 2000,
		SystemDiskPercent:    40,
		CPUTemperatureC:      float64Ptr(50),
		RemoteIPs:            []string{"1.1.1.1"},
	}
	if err := a.Add(metrics, firstTime); err != nil {
		t.Fatal(err)
	}
	metrics.CPUPercent = 40
	metrics.RAMMB = 50
	metrics.BytesSent = 300
	metrics.BytesRecv = 400
	metrics.DiskReadBytesPerSec = 3000
	metrics.DiskWriteBytesPerSec = 4000
	metrics.SystemDiskPercent = 60
	metrics.CPUTemperatureC = float64Ptr(60)
	metrics.RemoteIPs = []string{"1.1.1.1", "8.8.8.8"}
	if err := a.Add(metrics, firstTime.Add(20*time.Second)); err != nil {
		t.Fatal(err)
	}

	if got := a.DrainBefore(firstTime.Add(30 * time.Second)); len(got) != 0 {
		t.Fatalf("current minute should not be flushed: %+v", got)
	}
	rows := a.DrainBefore(firstTime.Add(time.Minute))
	if len(rows) != 1 {
		t.Fatalf("got %d rows, want 1", len(rows))
	}
	row := rows[0]
	if row.BytesSent.String() != "400" || row.BytesRecv.String() != "600" {
		t.Fatalf("unexpected byte totals: sent=%s recv=%s", row.BytesSent, row.BytesRecv)
	}
	if row.AvgCPUPercent != 30 || row.AvgRAMMB != 40 || row.SampleCount != 2 {
		t.Fatalf("unexpected averages: %+v", row)
	}
	if row.AvgDiskReadBytesPerSec != 2000 || row.AvgDiskWriteBytesPerSec != 3000 ||
		row.AvgSystemDiskPercent != 50 || row.AvgCPUTemperatureC == nil || *row.AvgCPUTemperatureC != 55 {
		t.Fatalf("unexpected disk or temperature averages: %+v", row)
	}
	if len(row.RemoteIPs) != 2 || row.RemoteIPs[0] != "1.1.1.1" || row.RemoteIPs[1] != "8.8.8.8" {
		t.Fatalf("unexpected IP set: %v", row.RemoteIPs)
	}
}

func TestRestoreMergesConcurrentSamples(t *testing.T) {
	a := New()
	start := time.Date(2026, 12, 7, 10, 4, 0, 0, time.UTC)
	if err := a.Add(contract.ProcessMetrics{PID: 1, AppName: "x", CPUPercent: 10, RAMMB: 20, BytesSent: 3, BytesRecv: 4}, start); err != nil {
		t.Fatal(err)
	}
	drained := a.DrainAll()
	if err := a.Add(contract.ProcessMetrics{PID: 1, AppName: "x", CPUPercent: 30, RAMMB: 40, BytesSent: 5, BytesRecv: 6}, start.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := a.Restore(drained); err != nil {
		t.Fatal(err)
	}
	rows := a.DrainAll()
	if len(rows) != 1 || rows[0].BytesSent.String() != "8" ||
		rows[0].AvgCPUPercent != 20 || rows[0].SampleCount != 2 {
		t.Fatalf("restore did not merge samples: %+v", rows)
	}
}

func TestConcurrentAddAndDrain(t *testing.T) {
	a := New()
	timestamp := time.Date(2026, 12, 7, 10, 4, 10, 0, time.UTC)

	var writers sync.WaitGroup
	for worker := 0; worker < 8; worker++ {
		writers.Add(1)
		go func() {
			defer writers.Done()
			for sample := 0; sample < 1000; sample++ {
				err := a.Add(contract.ProcessMetrics{
					PID:       9,
					AppName:   "app.exe",
					BytesSent: 1,
					BytesRecv: 2,
					RemoteIPs: []string{},
				}, timestamp)
				if err != nil {
					t.Errorf("add metric: %v", err)
					return
				}
			}
		}()
	}

	var drainers sync.WaitGroup
	var sampleTotal atomic.Int64
	drainers.Add(1)
	go func() {
		defer drainers.Done()
		for index := 0; index < 100; index++ {
			for _, row := range a.DrainAll() {
				sampleTotal.Add(row.SampleCount)
			}
			runtime.Gosched()
		}
	}()
	writers.Wait()
	drainers.Wait()
	for _, row := range a.DrainAll() {
		sampleTotal.Add(row.SampleCount)
		sent, err := strconv.ParseInt(row.BytesSent.String(), 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		if sent != row.SampleCount {
			t.Fatalf("drained %d samples with %d sent bytes", row.SampleCount, sent)
		}
		if row.BytesRecv.String() != fmt.Sprint(row.SampleCount*2) {
			t.Fatalf("unexpected received byte total %s for %d samples", row.BytesRecv, row.SampleCount)
		}
	}
	if got := sampleTotal.Load(); got != 8000 {
		t.Fatalf("drained %d samples, want 8000", got)
	}
}

func float64Ptr(value float64) *float64 {
	return &value
}
