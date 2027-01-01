package server

// Phase 875c — production wiring regressions:
//   - JA4PROXY-2026-0137: Server.Serve must start the pipeline's background
//     workers and NewWithConfigPath must register OnScored so the async final
//     event is emitted (PHASE_875.md :276-279).
//   - HandleConn emits EventPhaseProvisional iff result.Deferred, otherwise
//     EventPhaseFinal (:278-279).
//   - EmitConnectionEvent reads provenance (ASN/ASNOrg/JA4X) from the
//     PipelineResult, not the ConnectionContext (JA4PROXY-2026-0139).

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"testing"
	"time"

	"github.com/sirupsen/logrus"

	"github.com/seanpor/ja4proxy/internal/config"
	"github.com/seanpor/ja4proxy/internal/security"
	"github.com/seanpor/ja4proxy/internal/testutil/tlsfixture"
	webhook "github.com/seanpor/ja4proxy/internal/webhook"
)

func TestNewWithConfigPath_WiresOnScoredFinalEvent(t *testing.T) {
	log := logrus.New()
	log.SetOutput(&bytes.Buffer{})

	cfg := newColdStartConfig(t)
	srv, err := NewWithConfigPath(cfg, "", log)
	if err != nil {
		t.Fatalf("NewWithConfigPath: %v", err)
	}
	if srv.Pipeline == nil || srv.Pipeline.OnScored == nil {
		t.Fatal("NewWithConfigPath must register Pipeline.OnScored for EventPhaseFinal")
	}

	srv.Dispatcher = &webhook.Dispatcher{}
	srv.StreamEventQueue = make(chan []byte, 4)

	connCtx := &security.ConnectionContext{
		ClientIP:     "192.0.2.10",
		ClientPort:   12345,
		ConnectionID: "conn-875c",
		JA4:          "t13d1516h2_8daaf6152771_b65345719460",
		// Deliberately leave connCtx.ASN/ASNOrg/JA4X zero: provenance must
		// come from the result (the worker never mutates connCtx).
	}
	result := &security.PipelineResult{
		Action:  "allow",
		Score:   42,
		ASN:     64500,
		ASNOrg:  "Test Org",
		JA4X:    "ja4x-abc",
		Signals: []security.RiskSignal{{Name: "policy:r1", Score: 5, Weight: 1}},
	}

	srv.Pipeline.OnScored(connCtx, result)

	select {
	case raw := <-srv.StreamEventQueue:
		var ev map[string]interface{}
		if err := json.Unmarshal(raw, &ev); err != nil {
			t.Fatalf("event JSON: %v", err)
		}
		if got := ev["ja4proxy.event_phase"]; got != string(EventPhaseFinal) {
			t.Errorf("event_phase = %v, want %q", got, EventPhaseFinal)
		}
		if got := ev["event.risk_score"]; got != float64(42) {
			t.Errorf("event.risk_score = %v, want 42", got)
		}
		if got := ev["client.as.number"]; got != float64(64500) {
			t.Errorf("client.as.number = %v, want 64500", got)
		}
		if got := ev["client.as.organization.name"]; got != "Test Org" {
			t.Errorf("client.as.organization.name = %v, want Test Org", got)
		}
		if got := ev["ja4proxy.fingerprint.ja4x"]; got != "ja4x-abc" {
			t.Errorf("ja4proxy.fingerprint.ja4x = %v, want ja4x-abc", got)
		}
	case <-time.After(time.Second):
		t.Fatal("OnScored did not emit an EventPhaseFinal stream event")
	}
}

// testPipelineRedis is a zero-value in-memory RedisReader so TestServe can run
// the full scoring worker without a live Redis.
type testPipelineRedis struct{}

func (testPipelineRedis) GetDial(context.Context) int { return 0 }
func (testPipelineRedis) SIsMember(context.Context, string, interface{}) bool {
	return false
}
func (testPipelineRedis) SlidingWindowCount(context.Context, string, float64, int) int {
	return 0
}
func (testPipelineRedis) HGetAll(context.Context, string) map[string]string { return nil }
func (testPipelineRedis) GetString(context.Context, string) string          { return "" }
func (testPipelineRedis) SetString(context.Context, string, string, int)    {}
func (testPipelineRedis) Exists(context.Context, string) bool               { return false }
func (testPipelineRedis) Ping(context.Context) error                        { return nil }
func (testPipelineRedis) ZAdd(context.Context, string, float64, string)     {}
func (testPipelineRedis) ZRemRangeByScore(context.Context, string, float64, float64) {
}
func (testPipelineRedis) ZRange(context.Context, string, int64, int64) []string { return nil }
func (testPipelineRedis) ZCard(context.Context, string) int64                   { return 0 }
func (testPipelineRedis) ZRangeScores(context.Context, string, int64, int64) []float64 {
	return nil
}
func (testPipelineRedis) Incr(context.Context, string) (int64, error) { return 0, nil }
func (testPipelineRedis) Expire(context.Context, string, time.Duration) error {
	return nil
}
func (testPipelineRedis) CountKeys(context.Context, string) int { return 0 }

func TestServe_StartsBackgroundWorkers_AsyncScoringEmitsFinalEvent(t *testing.T) {
	log := logrus.New()
	log.SetOutput(&bytes.Buffer{})

	cfg := config.DefaultConfig()
	cfg.Metrics.Enabled = false
	cfg.Proxy.BindHost = "127.0.0.1"
	cfg.Proxy.BindPort = 0

	p := security.NewPipeline(BuildPipelineConfig(cfg), testPipelineRedis{}, log)
	scored := make(chan *security.PipelineResult, 1)
	p.OnScored = func(_ *security.ConnectionContext, r *security.PipelineResult) {
		cp := *r
		scored <- &cp
	}
	srv := &Server{
		Cfg:       cfg,
		Log:       log,
		Pipeline:  p,
		AcceptSem: make(chan struct{}, 1),
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	serveDone := make(chan struct{})
	go func() {
		defer close(serveDone)
		srv.Serve(ctx)
	}()

	connCtx := &security.ConnectionContext{
		ClientIP:     "192.0.2.20",
		ClientPort:   23456,
		ConnectionID: "conn-async-875c",
		JA4:          "t13d1516h2_8daaf6152771_b65345719460",
		ParsedIP:     net.ParseIP("192.0.2.20"),
		ALPN:         "h2",
		SNI:          "example.com",
	}
	res := srv.Pipeline.Process(ctx, connCtx)
	if res == nil || !res.Deferred {
		t.Fatalf("async Process must return a Deferred stub, got %+v", res)
	}

	select {
	case got := <-scored:
		if got.Deferred {
			t.Fatalf("OnScored called with Deferred result: %+v", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Serve did not start background workers: OnScored never fired after Deferred Process")
	}
	cancel()
	select {
	case <-serveDone:
	case <-time.After(3 * time.Second):
		t.Fatal("Serve did not stop on context cancellation")
	}
}

func TestHandleConn_EventPhaseSplit(t *testing.T) {
	enabled := true
	blockConfig := config.ConnectionPolicyConfig{
		Enabled:       &enabled,
		Mode:          "enforce",
		DefaultAction: "pipeline",
		Rules: []config.PolicyRuleConfig{
			{Name: "block-example", Action: "block", Match: config.PolicyMatchYAML{SNI: []string{"example.com"}}},
		},
	}

	cases := []struct {
		name       string
		connection config.ConnectionPolicyConfig
		wantPhase  EventPhase
	}{
		{"async deferred emits provisional", config.ConnectionPolicyConfig{}, EventPhaseProvisional},
		{"policy block verdict emits final", blockConfig, EventPhaseFinal},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, cfg := newTestServer(t)
			cfg.Proxy.BackendHost = "127.0.0.1"
			cfg.Proxy.BackendPort = 1 // closed: forward fails fast
			cfg.ConnectionPolicy = tc.connection
			s.Dispatcher = &webhook.Dispatcher{}
			s.StreamEventQueue = make(chan []byte, 8)
			p := security.NewPipeline(BuildPipelineConfig(cfg), nil, s.Log)
			s.Pipeline = p

			clientConn, serverConn := net.Pipe()
			done := make(chan struct{})
			go func() {
				defer close(done)
				s.HandleConn(context.Background(), serverConn)
			}()

			hello := tlsfixture.Build(tlsfixture.Spec{
				LegacyVersion: 0x0303,
				SNI:           "example.com",
				ALPN:          []string{"h2"},
				SupportedVers: []uint16{0x0304},
			})
			_, _ = clientConn.Write(hello)

			var raw []byte
			select {
			case raw = <-s.StreamEventQueue:
			case <-time.After(2 * time.Second):
				t.Fatal("HandleConn did not emit a connection event")
			}
			_ = clientConn.Close()
			_ = serverConn.Close()
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("HandleConn hung")
			}

			var ev map[string]interface{}
			if err := json.Unmarshal(raw, &ev); err != nil {
				t.Fatalf("event JSON: %v", err)
			}
			if got := ev["ja4proxy.event_phase"]; got != string(tc.wantPhase) {
				t.Fatalf("event_phase = %v, want %q", got, tc.wantPhase)
			}
		})
	}
}
