package server

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/sirupsen/logrus"

	"github.com/seanpor/ja4proxy/internal/config"
	"github.com/seanpor/ja4proxy/internal/health"
	redisclient "github.com/seanpor/ja4proxy/internal/redis"
	"github.com/seanpor/ja4proxy/internal/security"
)

func newServerWithMiniRedis(t *testing.T) (*Server, *miniredis.Miniredis) {
	t.Helper()
	mr := miniredis.RunT(t)
	host, portStr, _ := net.SplitHostPort(mr.Addr())
	port := 0
	for _, ch := range portStr {
		port = port*10 + int(ch-'0')
	}
	rc := redisclient.New(redisclient.Config{Host: host, Port: port}, logrus.New())
	t.Cleanup(func() { _ = rc.Close() })
	cfg := config.DefaultConfig()
	log := logrus.New()
	log.SetOutput(&bytes.Buffer{})
	srv := &Server{
		Cfg:              cfg,
		Log:              log,
		Redis:            rc,
		HealthState:      health.New(health.Config{FailThreshold: 3}),
		StreamEventQueue: make(chan []byte, 64),
		NodeID:           "test-node",
	}
	return srv, mr
}

func TestEmitConnectionEvent_WritesStreamWhenDispatcherNil(t *testing.T) {
	srv, mr := newServerWithMiniRedis(t)
	srv.Dispatcher = nil

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go srv.StreamEventWorker(ctx, "events:connection", time.Second)

	srv.EmitConnectionEvent(
		&security.ConnectionContext{ClientIP: "203.0.113.9", ClientPort: 44444, ConnectionID: "c1"},
		&security.PipelineResult{Action: "block", Score: 85, Dial: 50},
		"127.0.0.1",
		EventPhaseFinal,
	)

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		entries, err := mr.Stream("events:connection")
		if err == nil && len(entries) >= 1 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("expected events:connection entry even when s.Dispatcher == nil")
}

func TestLivez_IgnoresRedisOutage(t *testing.T) {
	srv, mr := newServerWithMiniRedis(t)
	mr.Close()

	req := httptest.NewRequest(http.MethodGet, "/livez", nil)
	rec := httptest.NewRecorder()
	srv.HandleLivez(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("/livez returned %d on Redis outage, want 200", rec.Code)
	}
}

func TestReadyz_Returns503WhenDraining(t *testing.T) {
	srv, _ := newServerWithMiniRedis(t)
	req := httptest.NewRequest(http.MethodGet, "/readyz", nil)
	rec := httptest.NewRecorder()
	srv.HandleReadyz(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("/readyz returned %d when healthy, want 200", rec.Code)
	}
	srv.draining.Store(true)
	rec2 := httptest.NewRecorder()
	srv.HandleReadyz(rec2, req)
	if rec2.Code != http.StatusServiceUnavailable {
		t.Fatalf("/readyz returned %d when draining, want 503", rec2.Code)
	}
}

func TestMetricsMiddleware_UnauthFloodDoesNotBlockAuthedScrape(t *testing.T) {
	limiter := NewMetricsRateLimiter(1, 1)
	var h http.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	h = MetricsRateLimitMiddleware(h, limiter, nil)
	h = MetricsAuthMiddleware(h, "secret-token")

	for i := 0; i < 10; i++ {
		req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
		req.RemoteAddr = "198.51.100.7:12345"
		req.Header.Set("Authorization", "Bearer wrong")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 on bad token, got %d", rec.Code)
		}
	}
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	req.RemoteAddr = "198.51.100.7:12345"
	req.Header.Set("Authorization", "Bearer secret-token")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("unauth flood starved authed scrape: got %d", rec.Code)
	}
}

func TestClassifyConnError_AllSourcesMapped(t *testing.T) {
	if got := ClassifyConnError("client_read_post_proxy_hdr", context.DeadlineExceeded); got != "client_read_post_proxy_timeout" {
		t.Fatalf("got %q, want client_read_post_proxy_timeout", got)
	}
	if got := ClassifyConnError("backend_proxy_header", context.DeadlineExceeded); got != "backend_proxy_header_timeout" {
		t.Fatalf("got %q, want backend_proxy_header_timeout", got)
	}
}
