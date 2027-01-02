package redis

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	dto "github.com/prometheus/client_model/go"
	"github.com/sirupsen/logrus"

	"github.com/seanpor/ja4proxy/internal/metrics"
)

// TestCircuitBreaker_BlackholeTripsFast verifies that a blackholed Redis VIP
// (accepts TCP, never responds) fails fast under the 50ms hot-path timeout
// with MaxRetries: -1, notifies the observer, and does not stall 10-40s
// (Phase 879a, [STATE-01]).
func TestCircuitBreaker_BlackholeTripsFast(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	// Accept and hold connections open silently (blackhole).
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				<-stop
				_ = conn.Close()
			}(c)
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	var port int
	_, _ = net.LookupHost(host)
	for i := 0; i < len(portStr); i++ {
		port = port*10 + int(portStr[i]-'0')
	}

	log := logrus.New()
	log.SetLevel(logrus.PanicLevel)
	rc := New(Config{
		Host:    host,
		Port:    port,
		Timeout: 5 * time.Second, // legacy config value must NOT disable 50ms hot-path cap
	}, log)
	defer rc.Close()

	var fails atomic.Int32
	var successes atomic.Int32
	rc.SetResultObserver(func(err error) {
		if err != nil {
			fails.Add(1)
		} else {
			successes.Add(1)
		}
	})

	start := time.Now()
	for i := 0; i < 3; i++ {
		_ = rc.GetDial(context.Background())
	}
	elapsed := time.Since(start)
	if elapsed > 600*time.Millisecond {
		t.Fatalf("3 blackholed GetDial calls took %v (want < 600ms; check MaxRetries:-1 and 50ms timeouts)", elapsed)
	}
	if fails.Load() < 3 {
		t.Fatalf("expected >= 3 failure notifications, got %d (successes=%d)", fails.Load(), successes.Load())
	}

	// Verify metric gauge exists and is readable.
	var m dto.Metric
	if err := metrics.RedisCircuitState.Write(&m); err != nil {
		t.Fatalf("RedisCircuitState write failed: %v", err)
	}
}

// TestNew_WiresIntegrityKeyFileWhenPresent verifies redis.New preserves
// cfg.IntegrityKeyFile instead of hardcoding "" (Phase 879b, [STATE-02]).
func TestNew_WiresIntegrityKeyFileWhenPresent(t *testing.T) {
	rc := New(Config{
		Host:             "127.0.0.1",
		Port:             6379,
		IntegrityKeyFile: "/tmp/nonexistent-custom-integrity.key",
	}, logrus.New())
	defer rc.Close()
	if rc.integrityKeyFile != "/tmp/nonexistent-custom-integrity.key" {
		t.Fatalf("redis.New dropped IntegrityKeyFile: got %q", rc.integrityKeyFile)
	}
}
