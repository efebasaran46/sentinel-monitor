package aggregator

import (
	"encoding/json"
	"errors"
	"math"
	"math/big"
	"sort"
	"sync"
	"time"

	"supheli-aktivite-araci/go-service/internal/contract"
)

type Summary struct {
	WindowStart             time.Time   `json:"window_start"`
	WindowEnd               time.Time   `json:"window_end"`
	PID                     uint32      `json:"pid"`
	AppName                 string      `json:"app_name"`
	BytesSent               json.Number `json:"bytes_sent"`
	BytesRecv               json.Number `json:"bytes_recv"`
	AvgCPUPercent           float64     `json:"avg_cpu_percent"`
	AvgRAMMB                float64     `json:"avg_ram_mb"`
	AvgDiskReadBytesPerSec  float64     `json:"avg_disk_read_bytes_per_sec"`
	AvgDiskWriteBytesPerSec float64     `json:"avg_disk_write_bytes_per_sec"`
	AvgSystemDiskPercent    float64     `json:"avg_system_disk_percent"`
	AvgCPUTemperatureC      *float64    `json:"avg_cpu_temperature_c"`
	RemoteIPs               []string    `json:"remote_ips"`
	SampleCount             int64       `json:"sample_count"`
}

type processKey struct {
	pid     uint32
	appName string
}

type accumulator struct {
	sent           big.Int
	recv           big.Int
	cpuSum         float64
	ramSum         float64
	diskReadSum    float64
	diskWriteSum   float64
	systemDiskSum  float64
	cpuTempSum     float64
	cpuTempSamples int64
	samples        int64
	remoteIPs      map[string]struct{}
}

type Aggregator struct {
	mu      sync.Mutex
	buckets map[int64]map[processKey]*accumulator
}

func New() *Aggregator {
	return &Aggregator{buckets: make(map[int64]map[processKey]*accumulator)}
}

func (a *Aggregator) Add(metrics contract.ProcessMetrics, timestamp time.Time) error {
	windowStart := timestamp.UTC().Truncate(time.Minute)
	windowKey := windowStart.Unix()
	key := processKey{pid: metrics.PID, appName: metrics.AppName}

	a.mu.Lock()
	defer a.mu.Unlock()
	processes := a.buckets[windowKey]
	if processes == nil {
		processes = make(map[processKey]*accumulator)
		a.buckets[windowKey] = processes
	}
	current := processes[key]
	if current == nil {
		current = &accumulator{remoteIPs: make(map[string]struct{})}
		processes[key] = current
	}
	if current.samples == math.MaxInt64 {
		return errors.New("summary sample count overflow")
	}

	var sent, received big.Int
	sent.SetUint64(metrics.BytesSent)
	received.SetUint64(metrics.BytesRecv)
	current.sent.Add(&current.sent, &sent)
	current.recv.Add(&current.recv, &received)
	current.cpuSum += metrics.CPUPercent
	current.ramSum += metrics.RAMMB
	current.diskReadSum += metrics.DiskReadBytesPerSec
	current.diskWriteSum += metrics.DiskWriteBytesPerSec
	current.systemDiskSum += metrics.SystemDiskPercent
	if metrics.CPUTemperatureC != nil {
		current.cpuTempSum += *metrics.CPUTemperatureC
		current.cpuTempSamples++
	}
	current.samples++
	for _, ip := range metrics.RemoteIPs {
		current.remoteIPs[ip] = struct{}{}
	}
	return nil
}

func (a *Aggregator) DrainBefore(cutoff time.Time) []Summary {
	cutoffKey := cutoff.UTC().Truncate(time.Minute).Unix()
	a.mu.Lock()
	defer a.mu.Unlock()

	var summaries []Summary
	for windowKey, processes := range a.buckets {
		if windowKey >= cutoffKey {
			continue
		}
		windowStart := time.Unix(windowKey, 0).UTC()
		for key, current := range processes {
			summaries = append(summaries, summaryFrom(windowStart, key, current))
		}
		delete(a.buckets, windowKey)
	}
	sort.Slice(summaries, func(i, j int) bool {
		if summaries[i].WindowStart.Equal(summaries[j].WindowStart) {
			if summaries[i].PID == summaries[j].PID {
				return summaries[i].AppName < summaries[j].AppName
			}
			return summaries[i].PID < summaries[j].PID
		}
		return summaries[i].WindowStart.Before(summaries[j].WindowStart)
	})
	return summaries
}

func (a *Aggregator) DrainAll() []Summary {
	a.mu.Lock()
	defer a.mu.Unlock()

	var summaries []Summary
	for windowKey, processes := range a.buckets {
		windowStart := time.Unix(windowKey, 0).UTC()
		for key, current := range processes {
			summaries = append(summaries, summaryFrom(windowStart, key, current))
		}
		delete(a.buckets, windowKey)
	}
	sort.Slice(summaries, func(i, j int) bool {
		if summaries[i].WindowStart.Equal(summaries[j].WindowStart) {
			return summaries[i].PID < summaries[j].PID
		}
		return summaries[i].WindowStart.Before(summaries[j].WindowStart)
	})
	return summaries
}

func (a *Aggregator) Restore(summaries []Summary) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	for _, summary := range summaries {
		windowKey := summary.WindowStart.UTC().Truncate(time.Minute).Unix()
		processes := a.buckets[windowKey]
		if processes == nil {
			processes = make(map[processKey]*accumulator)
			a.buckets[windowKey] = processes
		}
		key := processKey{pid: summary.PID, appName: summary.AppName}
		current := processes[key]
		if current == nil {
			current = &accumulator{remoteIPs: make(map[string]struct{})}
			processes[key] = current
		}

		var sent, received big.Int
		if _, ok := sent.SetString(summary.BytesSent.String(), 10); !ok {
			return errors.New("invalid bytes_sent in summary restore")
		}
		if _, ok := received.SetString(summary.BytesRecv.String(), 10); !ok {
			return errors.New("invalid bytes_recv in summary restore")
		}
		current.sent.Add(&current.sent, &sent)
		current.recv.Add(&current.recv, &received)
		current.cpuSum += summary.AvgCPUPercent * float64(summary.SampleCount)
		current.ramSum += summary.AvgRAMMB * float64(summary.SampleCount)
		current.diskReadSum += summary.AvgDiskReadBytesPerSec * float64(summary.SampleCount)
		current.diskWriteSum += summary.AvgDiskWriteBytesPerSec * float64(summary.SampleCount)
		current.systemDiskSum += summary.AvgSystemDiskPercent * float64(summary.SampleCount)
		if summary.AvgCPUTemperatureC != nil {
			current.cpuTempSum += *summary.AvgCPUTemperatureC * float64(summary.SampleCount)
			current.cpuTempSamples += summary.SampleCount
		}
		if math.MaxInt64-current.samples < summary.SampleCount {
			return errors.New("summary sample count overflow")
		}
		current.samples += summary.SampleCount
		for _, ip := range summary.RemoteIPs {
			current.remoteIPs[ip] = struct{}{}
		}
	}
	return nil
}

func summaryFrom(windowStart time.Time, key processKey, current *accumulator) Summary {
	ips := make([]string, 0, len(current.remoteIPs))
	for ip := range current.remoteIPs {
		ips = append(ips, ip)
	}
	sort.Strings(ips)
	summary := Summary{
		WindowStart:             windowStart,
		WindowEnd:               windowStart.Add(time.Minute),
		PID:                     key.pid,
		AppName:                 key.appName,
		BytesSent:               json.Number(current.sent.String()),
		BytesRecv:               json.Number(current.recv.String()),
		AvgCPUPercent:           current.cpuSum / float64(current.samples),
		AvgRAMMB:                current.ramSum / float64(current.samples),
		AvgDiskReadBytesPerSec:  current.diskReadSum / float64(current.samples),
		AvgDiskWriteBytesPerSec: current.diskWriteSum / float64(current.samples),
		AvgSystemDiskPercent:    current.systemDiskSum / float64(current.samples),
		RemoteIPs:               ips,
		SampleCount:             current.samples,
	}
	if current.cpuTempSamples > 0 {
		average := current.cpuTempSum / float64(current.cpuTempSamples)
		summary.AvgCPUTemperatureC = &average
	}
	return summary
}
