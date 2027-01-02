package server

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	dto "github.com/prometheus/client_model/go"
	"github.com/sirupsen/logrus"

	"github.com/seanpor/ja4proxy/internal/config"
	"github.com/seanpor/ja4proxy/internal/health"
	"github.com/seanpor/ja4proxy/internal/metrics"
	"github.com/seanpor/ja4proxy/internal/security"
)

func metricCounterVal(t *testing.T, c interface{ Write(*dto.Metric) error }) float64 {
	t.Helper()
	var m dto.Metric
	if err := c.Write(&m); err != nil {
		t.Fatalf("metric write: %v", err)
	}
	if m.Counter == nil {
		return 0
	}
	return m.Counter.GetValue()
}

func makeProxyV2IPv4(srcIP, dstIP net.IP, srcPort, dstPort uint16) []byte {
	var b bytes.Buffer
	b.Write([]byte{0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A})
	b.WriteByte(0x21)
	b.WriteByte(0x11)
	_ = binary.Write(&b, binary.BigEndian, uint16(12))
	b.Write(srcIP.To4())
	b.Write(dstIP.To4())
	_ = binary.Write(&b, binary.BigEndian, srcPort)
	_ = binary.Write(&b, binary.BigEndian, dstPort)
	return b.Bytes()
}

func runOneHandleConnWithPeer(t *testing.T, cfg *config.Config, peerIP string, payload []byte) (seenIP string) {
	t.Helper()
	log := logrus.New()
	log.SetOutput(&bytes.Buffer{})
	p := security.NewPipeline(BuildPipelineConfig(cfg), nil, log)
	p.Sync = true
	gotIP := make(chan string, 1)
	p.OnScored = func(conn *security.ConnectionContext, _ *security.PipelineResult) {
		select {
		case gotIP <- conn.ClientIP:
		default:
		}
	}
	srv := &Server{
		Cfg:          cfg,
		Log:          log,
		Pipeline:     p,
		HealthState:  health.New(health.Config{FailThreshold: 3}),
		AcceptSem:    make(chan struct{}, 16),
		TarpitPerIP:  make(map[string]int),
		TrustedCIDRs: config.BuildTrustedCIDRs(cfg),
	}
	srv.ReloadTrustedCIDRs(context.Background(), cfg)

	clientSide, serverSide := net.Pipe()
	wrapped := &fakeAddrConn{
		Conn:   serverSide,
		remote: &net.TCPAddr{IP: net.ParseIP(peerIP), Port: 54321},
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.HandleConn(context.Background(), wrapped)
	}()
	_, _ = clientSide.Write(payload)
	_ = clientSide.Close()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("HandleConn timed out")
	}
	// Capture ClientIP from log output if OnScored isn't called in Sync mode.
	select {
	case seenIP = <-gotIP:
		return seenIP
	default:
	}
	return seenIP
}

func runHandleConnCaptureIP(t *testing.T, cfg *config.Config, peerIP string, payload []byte) string {
	t.Helper()
	var logBuf bytes.Buffer
	log := logrus.New()
	log.SetFormatter(&logrus.JSONFormatter{})
	log.SetOutput(&logBuf)

	p := security.NewPipeline(BuildPipelineConfig(cfg), nil, log)
	p.Sync = true
	srv := &Server{
		Cfg:          cfg,
		Log:          log,
		Pipeline:     p,
		HealthState:  health.New(health.Config{FailThreshold: 3}),
		AcceptSem:    make(chan struct{}, 16),
		TarpitPerIP:  make(map[string]int),
		TrustedCIDRs: config.BuildTrustedCIDRs(cfg),
	}
	srv.ReloadTrustedCIDRs(context.Background(), cfg)

	clientSide, serverSide := net.Pipe()
	wrapped := &fakeAddrConn{
		Conn:   serverSide,
		remote: &net.TCPAddr{IP: net.ParseIP(peerIP), Port: 54321},
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.HandleConn(context.Background(), wrapped)
	}()
	_, _ = clientSide.Write(payload)
	_ = clientSide.Close()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("HandleConn timed out")
	}

	// Parse client_ip from the decision log line.
	for _, line := range bytes.Split(logBuf.Bytes(), []byte("\n")) {
		if bytes.Contains(line, []byte("connection decision")) {
			idx := bytes.Index(line, []byte(`"client_ip":"`))
			if idx >= 0 {
				rest := line[idx+len(`"client_ip":"`):]
				end := bytes.IndexByte(rest, '"')
				if end > 0 {
					return string(rest[:end])
				}
			}
		}
	}
	t.Fatalf("did not find connection decision log line in:\n%s", logBuf.String())
	return ""
}

// TestHandleConn_RejectsProxyHeaderWhenUpstreamTrustDisabled ensures
// static_cidrs ["10.0.0.0/8"] is ignored while upstream_trust.enabled is false
// (Phase 878c, [SEC-02]).
func TestHandleConn_RejectsProxyHeaderWhenUpstreamTrustDisabled(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Proxy.ProxyProtocol = true
	cfg.Proxy.ReadTimeout = 2
	cfg.Proxy.ConnectionTimeout = 1
	cfg.Proxy.BackendHost = "127.0.0.1"
	cfg.Proxy.BackendPort = 1
	cfg.UpstreamTrust.Enabled = false
	cfg.TrustedUpstreamSources.StaticCIDRs = []string{"10.0.0.0/8"}

	before := metricCounterVal(t, metrics.ProxyProtocolUntrustedTotal)
	payload := append(
		[]byte(fmt.Sprintf("PROXY TCP4 127.0.0.1 10.0.0.1 12345 443\r\n")),
		makeMinimalTLS13ClientHelloWithSessionID()...,
	)
	gotIP := runHandleConnCaptureIP(t, cfg, "10.1.2.3", payload)
	if gotIP != "10.1.2.3" {
		t.Fatalf("spoofed ClientIP accepted while upstream_trust.enabled=false: got %q, want 10.1.2.3", gotIP)
	}
	after := metricCounterVal(t, metrics.ProxyProtocolUntrustedTotal)
	if after <= before {
		t.Fatalf("ja4proxy_proxy_protocol_untrusted_total did not increment: before=%v after=%v", before, after)
	}
}

// TestHandleConn_AcceptsProxyV2FromExplicitTrustedCIDR verifies a trusted /32
// peer with upstream_trust.enabled=true resolves the real client IP without
// incrementing the untrusted counter.
func TestHandleConn_AcceptsProxyV2FromExplicitTrustedCIDR(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Proxy.ProxyProtocol = true
	cfg.Proxy.ReadTimeout = 2
	cfg.Proxy.ConnectionTimeout = 1
	cfg.Proxy.BackendHost = "127.0.0.1"
	cfg.Proxy.BackendPort = 1
	cfg.UpstreamTrust.Enabled = true
	cfg.TrustedUpstreamSources.StaticCIDRs = []string{"127.0.0.1/32"}

	before := metricCounterVal(t, metrics.ProxyProtocolUntrustedTotal)
	payload := append(
		makeProxyV2IPv4(net.ParseIP("203.0.113.42"), net.ParseIP("10.0.0.1"), 40000, 443),
		makeMinimalTLS13ClientHelloWithSessionID()...,
	)
	gotIP := runHandleConnCaptureIP(t, cfg, "127.0.0.1", payload)
	if gotIP != "203.0.113.42" {
		t.Fatalf("trusted PROXY v2 ClientIP not extracted: got %q, want 203.0.113.42", gotIP)
	}
	after := metricCounterVal(t, metrics.ProxyProtocolUntrustedTotal)
	if after != before {
		t.Fatalf("ja4proxy_proxy_protocol_untrusted_total incremented for trusted peer: before=%v after=%v", before, after)
	}
}

// TestHandleConn_RejectsProxyV2FromUntrustedPeer ensures an untrusted peer
// sending PROXY v2 keeps its real socket IP and increments the untrusted counter.
func TestHandleConn_RejectsProxyV2FromUntrustedPeer(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Proxy.ProxyProtocol = true
	cfg.Proxy.ReadTimeout = 2
	cfg.Proxy.ConnectionTimeout = 1
	cfg.Proxy.BackendHost = "127.0.0.1"
	cfg.Proxy.BackendPort = 1
	cfg.UpstreamTrust.Enabled = true
	cfg.TrustedUpstreamSources.StaticCIDRs = []string{"127.0.0.1/32"}

	before := metricCounterVal(t, metrics.ProxyProtocolUntrustedTotal)
	payload := append(
		makeProxyV2IPv4(net.ParseIP("127.0.0.1"), net.ParseIP("10.0.0.1"), 40000, 443),
		makeMinimalTLS13ClientHelloWithSessionID()...,
	)
	gotIP := runHandleConnCaptureIP(t, cfg, "198.51.100.7", payload)
	if gotIP != "198.51.100.7" {
		t.Fatalf("untrusted PROXY v2 ClientIP accepted: got %q, want 198.51.100.7", gotIP)
	}
	after := metricCounterVal(t, metrics.ProxyProtocolUntrustedTotal)
	if after <= before {
		t.Fatalf("ja4proxy_proxy_protocol_untrusted_total did not increment: before=%v after=%v", before, after)
	}
}

// TestGeoIP_RejectsIP2LocationBINMagic verifies OpenGeoIPDatabase rejects
// non-MaxMind .BIN files and increments ja4proxy_geoip_load_errors_total
// (Phase 878b, [SEC-01]).
func TestGeoIP_RejectsIP2LocationBINMagic(t *testing.T) {
	binPath := filepath.Join(t.TempDir(), "IP2LOCATION-LITE-DB1.BIN")
	if err := os.WriteFile(binPath, []byte("IP2LOCATION-DUMMY-BINARY-WITHOUT-MAXMIND-MARKER"), 0600); err != nil {
		t.Fatal(err)
	}
	before := metricCounterVal(t, metrics.GeoIPLoadErrorsTotal)
	log := logrus.New()
	log.SetOutput(&bytes.Buffer{})
	reader, err := OpenGeoIPDatabase(binPath, log)
	if err == nil || reader != nil {
		t.Fatalf("expected error rejecting IP2Location .BIN, got reader=%v err=%v", reader, err)
	}
	after := metricCounterVal(t, metrics.GeoIPLoadErrorsTotal)
	if after <= before {
		t.Fatalf("ja4proxy_geoip_load_errors_total did not increment: before=%v after=%v", before, after)
	}
}

// TestServerReload_RejectsInvalidConfigValidate ensures Server.Reload rejects
// configs failing cfg.Validate() while preserving the live config (Phase 878b).
func TestServerReload_RejectsInvalidConfigValidate(t *testing.T) {
	s, cfg := newTestServer(t)
	s.Pipeline = security.NewPipeline(BuildPipelineConfig(cfg), nil, s.Log)
	badPath := filepath.Join(t.TempDir(), "bad.yml")
	badYAML := `
risk_scorer:
  thresholds:
    flag: 90
    rate_limit: 50
    tarpit: 60
    block: 70
    ban: 10
`
	if err := os.WriteFile(badPath, []byte(badYAML), 0600); err != nil {
		t.Fatal(err)
	}
	s.CfgPath = badPath
	before := metricCounterVal(t, metrics.ConfigReloadFailuresTotal)
	if err := s.Reload(); err == nil {
		t.Fatal("expected Reload() to fail cfg.Validate() on inverted thresholds")
	}
	after := metricCounterVal(t, metrics.ConfigReloadFailuresTotal)
	if after <= before {
		t.Fatalf("ConfigReloadFailuresTotal did not increment: before=%v after=%v", before, after)
	}
	if s.Cfg != cfg {
		t.Error("Reload() replaced live s.Cfg despite validation failure")
	}
}
