package threatintel

import (
	"fmt"
	"testing"
)

func TestBloomFilterHasNoFalseNegativesAndLowFalsePositiveRate(t *testing.T) {
	filter := NewBloom(1000, 0.01)
	for i := 0; i < 1000; i++ {
		filter.Add(fmt.Sprintf("malicious-%d.invalid", i))
	}
	for i := 0; i < 1000; i++ {
		if !filter.Contains(fmt.Sprintf("malicious-%d.invalid", i)) {
			t.Fatalf("bloom filter lost inserted value %d", i)
		}
	}
	falsePositives := 0
	for i := 0; i < 10000; i++ {
		if filter.Contains(fmt.Sprintf("benign-%d.invalid", i)) {
			falsePositives++
		}
	}
	if falsePositives > 300 {
		t.Fatalf("bloom filter false positive count = %d, want <= 300", falsePositives)
	}
}

func TestEngineLookupsSnapshotAndVersioning(t *testing.T) {
	engine := New(
		[]string{"Malicious.INVALID.", "phishing.invalid"},
		[]string{"203.0.113.9", "2001:db8::1", "not-an-ip"},
		[]uint16{4444, 0},
	)
	if !engine.LookupDomain("malicious.invalid") {
		t.Fatal("expected normalized domain match")
	}
	if !engine.LookupDomain("PHISHING.INVALID.") {
		t.Fatal("expected case-insensitive domain match")
	}
	if engine.LookupDomain("benign.invalid") {
		t.Fatal("unexpected benign domain match")
	}
	if !engine.LookupIP("203.0.113.9") {
		t.Fatal("expected IP match")
	}
	if !engine.LookupIP("2001:0db8:0:0:0:0:0:1") {
		t.Fatal("expected canonical IPv6 match")
	}
	if engine.LookupIP("198.51.100.1") {
		t.Fatal("unexpected benign IP match")
	}
	if !engine.LookupEndpoint("198.51.100.1", 4444) {
		t.Fatal("expected blocked port match")
	}
	if engine.LookupEndpoint("198.51.100.1", 443) {
		t.Fatal("unexpected benign endpoint match")
	}
	if engine.Version() != "1" {
		t.Fatalf("initial version = %q, want 1", engine.Version())
	}

	snapshot := engine.Snapshot()
	if len(snapshot.Domains) != 2 || snapshot.Domains[0] != "malicious.invalid" ||
		snapshot.Domains[1] != "phishing.invalid" {
		t.Fatalf("unexpected snapshot domains: %v", snapshot.Domains)
	}
	if len(snapshot.IPs) != 2 || snapshot.IPs[0] != "2001:db8::1" || snapshot.IPs[1] != "203.0.113.9" {
		t.Fatalf("unexpected snapshot IPs: %v", snapshot.IPs)
	}
	if len(snapshot.BlockedPorts) != 1 || snapshot.BlockedPorts[0] != 4444 {
		t.Fatalf("unexpected snapshot ports: %v", snapshot.BlockedPorts)
	}
	if snapshot.WhitelistedHashes == nil {
		t.Fatal("snapshot whitelisted hashes must be an empty array, not nil")
	}

	if engine.AddDomain("malicious.invalid") {
		t.Fatal("duplicate domain should not bump version")
	}
	if engine.Version() != "1" {
		t.Fatalf("version changed after duplicate add: %q", engine.Version())
	}
	if !engine.AddDomain("new-threat.invalid") {
		t.Fatal("expected new domain add")
	}
	if !engine.AddIP("198.51.100.20") || !engine.AddPort(8443) {
		t.Fatal("expected new IP and port adds")
	}
	if engine.Version() != "4" {
		t.Fatalf("version after additions = %q, want 4", engine.Version())
	}
	if !engine.LookupDomain("new-threat.invalid") || !engine.LookupIP("198.51.100.20") ||
		!engine.LookupPort(8443) {
		t.Fatal("added indicators were not visible")
	}
	updated := engine.Snapshot()
	if len(updated.Domains) != 3 || len(updated.IPs) != 3 || len(updated.BlockedPorts) != 2 {
		t.Fatalf("unexpected updated snapshot: %+v", updated)
	}
}
