package security

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

// mockRedisRW extends mockRedisKV to implement the full RedisWriter interface.
type mockRedisRW struct {
	mockRedisKV
	setValues map[string]string
}

func newMockRedisRW() *mockRedisRW {
	return &mockRedisRW{
		mockRedisKV: mockRedisKV{
			hashes:  make(map[string]map[string]string),
			strings: make(map[string]string),
		},
		setValues: make(map[string]string),
	}
}

func (m *mockRedisRW) SetString(_ context.Context, key, value string, _ int) {
	m.setValues[key] = value
	m.strings[key] = value
}

func (m *mockRedisRW) Exists(_ context.Context, _ string) bool { return false }
func (m *mockRedisRW) Ping(_ context.Context) error            { return nil }

func defaultDNSEnrichmentCfg() *DNSEnrichmentConfig {
	return &DNSEnrichmentConfig{
		Enabled:           true,
		Workers:           1,
		NoPTRScore:        15,
		FCrDNSFailedScore: 20,
		ResidentialScore:  -10,
		TTL:               3600,
	}
}

func TestDNSEnrichment_Disabled_NoSignal(t *testing.T) {
	cfg := defaultDNSEnrichmentCfg()
	cfg.Enabled = false
	d := NewDNSEnrichment(cfg, newMockRedisRW(), nil)
	sig := d.GetSignal(context.Background(), &ConnectionContext{ParsedIP: net.ParseIP("1.2.3.4"), ClientIP: "1.2.3.4"})
	if sig != nil {
		t.Errorf("disabled: expected nil signal, got %v", sig)
	}
}

func TestDNSEnrichment_CachedNoPTR_Signal(t *testing.T) {
	r := newMockRedisRW()
	r.strings["dns:fcrdns:1.2.3.4"] = "no_ptr"
	d := NewDNSEnrichment(defaultDNSEnrichmentCfg(), r, nil)
	sig := d.GetSignal(context.Background(), &ConnectionContext{ParsedIP: net.ParseIP("1.2.3.4"), ClientIP: "1.2.3.4"})
	if sig == nil {
		t.Fatal("cached no_ptr: expected signal")
	}
	if sig.Name != "no_ptr" {
		t.Errorf("expected 'no_ptr', got %q", sig.Name)
	}
	if sig.Score <= 0 {
		t.Errorf("expected positive score, got %d", sig.Score)
	}
}

func TestDNSEnrichment_CachedFCrDNSFailed_Signal(t *testing.T) {
	r := newMockRedisRW()
	r.strings["dns:fcrdns:1.2.3.4"] = "fcrdns_failed"
	d := NewDNSEnrichment(defaultDNSEnrichmentCfg(), r, nil)
	sig := d.GetSignal(context.Background(), &ConnectionContext{ParsedIP: net.ParseIP("1.2.3.4"), ClientIP: "1.2.3.4"})
	if sig == nil {
		t.Fatal("cached fcrdns_failed: expected signal")
	}
	if sig.Name != "fcrdns_failed" {
		t.Errorf("expected 'fcrdns_failed', got %q", sig.Name)
	}
}

func TestDNSEnrichment_CachedResidential_NegativeSignal(t *testing.T) {
	r := newMockRedisRW()
	r.strings["dns:fcrdns:1.2.3.4"] = "confirmed_residential"
	d := NewDNSEnrichment(defaultDNSEnrichmentCfg(), r, nil)
	sig := d.GetSignal(context.Background(), &ConnectionContext{
		ParsedIP: net.ParseIP("1.2.3.4"),
		ClientIP: "1.2.3.4",
		ASN:      7922,
		ASNOrg:   "Comcast Cable",
	})
	if sig == nil {
		t.Fatal("confirmed_residential on verified residential ASN: expected signal")
	}
	if sig.Name != "residential_ptr" {
		t.Errorf("expected 'residential_ptr', got %q", sig.Name)
	}
	if sig.Score >= 0 {
		t.Errorf("expected negative score, got %d", sig.Score)
	}
}

func TestDNSEnrichment_NotCached_NoSignalEnqueues(t *testing.T) {
	r := newMockRedisRW()
	// No cached value — returns "" from GetString
	d := NewDNSEnrichment(defaultDNSEnrichmentCfg(), r, nil)
	sig := d.GetSignal(context.Background(), &ConnectionContext{ParsedIP: net.ParseIP("1.2.3.4"), ClientIP: "1.2.3.4", ALPN: "tls"})
	if sig != nil {
		t.Errorf("not cached: expected nil signal (enqueued), got %v", sig)
	}
	// Verify IP was enqueued
	select {
	case ip := <-d.queue:
		if ip != "1.2.3.4" {
			t.Errorf("enqueued IP = %q, want '1.2.3.4'", ip)
		}
	default:
		t.Error("not cached: expected IP to be enqueued in queue")
	}
}

func TestDNSEnrichment_BrowserALPN_NeverEnqueued(t *testing.T) {
	r := newMockRedisRW()
	d := NewDNSEnrichment(defaultDNSEnrichmentCfg(), r, nil)
	sig := d.GetSignal(context.Background(), &ConnectionContext{ParsedIP: net.ParseIP("1.2.3.4"), ClientIP: "1.2.3.4", ALPN: "h2"})
	if sig != nil {
		t.Errorf("h2 ALPN: expected nil signal, got %v", sig)
	}
	// Verify IP was NOT enqueued
	select {
	case ip := <-d.queue:
		t.Errorf("h2 ALPN: IP %q was enqueued but should not be", ip)
	default:
		// Expected: nothing enqueued
	}
}

func TestDNSEnrichment_RedisDown_FailOpen(t *testing.T) {
	// GetString returns "" (as if Redis is down) → enqueues, returns nil
	r := newMockRedisRW()
	d := NewDNSEnrichment(defaultDNSEnrichmentCfg(), r, nil)
	sig := d.GetSignal(context.Background(), &ConnectionContext{ParsedIP: net.ParseIP("10.0.0.1"), ClientIP: "10.0.0.1", ALPN: "tls"})
	if sig != nil {
		t.Errorf("redis down: expected nil signal (fail open), got %v", sig)
	}
}

type stubDNSResolver struct {
	ptrFn  func(ctx context.Context, addr string) ([]string, error)
	hostFn func(ctx context.Context, host string) ([]string, error)
}

func (s *stubDNSResolver) LookupAddr(ctx context.Context, addr string) ([]string, error) {
	return s.ptrFn(ctx, addr)
}

func (s *stubDNSResolver) LookupHost(ctx context.Context, host string) ([]string, error) {
	return s.hostFn(ctx, host)
}

func TestDNSEnrichment_CancelsStalledLookup(t *testing.T) {
	r := newMockRedisRW()
	cfg := defaultDNSEnrichmentCfg()
	cfg.LookupTimeout = 150 * time.Millisecond
	cfg.NegativeTTLSec = 300
	d := NewDNSEnrichment(cfg, r, nil)
	d.resolver = &stubDNSResolver{
		ptrFn: func(ctx context.Context, _ string) ([]string, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		},
		hostFn: func(_ context.Context, _ string) ([]string, error) {
			return nil, errors.New("unreachable")
		},
	}

	start := time.Now()
	d.enrich(context.Background(), "198.51.100.55")
	if elapsed := time.Since(start); elapsed > 400*time.Millisecond {
		t.Fatalf("stalled DNS lookup took %v, want < 400ms", elapsed)
	}
	if got := r.strings["dns:fcrdns:198.51.100.55"]; got != "lookup_timeout" {
		t.Fatalf("expected negative cache lookup_timeout, got %q", got)
	}
}

func TestDNSEnrichment_NoDiscountForDatacenterASNWithHomePTR(t *testing.T) {
	r := newMockRedisRW()
	r.strings["dns:fcrdns:198.51.100.99"] = "confirmed_residential"
	d := NewDNSEnrichment(defaultDNSEnrichmentCfg(), r, nil)
	if sig := d.GetSignal(context.Background(), &ConnectionContext{ClientIP: "198.51.100.99", ASN: 0}); sig != nil {
		t.Fatalf("expected no residential PTR discount on unknown ASN, got %+v", sig)
	}
	if sig := d.GetSignal(context.Background(), &ConnectionContext{ClientIP: "198.51.100.99", ASN: 16509, ASNOrg: "Amazon Cloud"}); sig != nil {
		t.Fatalf("expected no residential PTR discount on datacenter ASN, got %+v", sig)
	}
}
