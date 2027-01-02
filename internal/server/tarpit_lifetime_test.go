package server

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"testing"
	"time"

	dto "github.com/prometheus/client_model/go"
	"github.com/sirupsen/logrus"

	"github.com/seanpor/ja4proxy/internal/config"
	"github.com/seanpor/ja4proxy/internal/health"
	"github.com/seanpor/ja4proxy/internal/metrics"
	"github.com/seanpor/ja4proxy/internal/security"
)

func readCounter(t *testing.T, c interface{ Write(*dto.Metric) error }) float64 {
	t.Helper()
	var m dto.Metric
	if err := c.Write(&m); err != nil {
		t.Fatal(err)
	}
	return m.GetCounter().GetValue()
}

// TestServerTarpit_EnforcesHardMaxLifetimeUnderTrickle proves trickling 1 byte
// every 50ms cannot extend Server.Tarpit beyond MaxLifetimeSeconds (Phase 880a, [MEM-01]).
func TestServerTarpit_EnforcesHardMaxLifetimeUnderTrickle(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	// Trickling fake tarpit server: drips 1 byte every 50ms forever.
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		tk := time.NewTicker(50 * time.Millisecond)
		defer tk.Stop()
		for {
			select {
			case <-stop:
				return
			case <-tk.C:
				if _, werr := conn.Write([]byte{0x16}); werr != nil {
					return
				}
			}
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	var port int
	fmt.Sscanf(portStr, "%d", &port)

	cfg := config.DefaultConfig()
	cfg.Proxy.TarpitHost = host
	cfg.Proxy.TarpitPort = config.FlexInt(port)
	cfg.Tarpit.MaxActiveConnections = 10
	cfg.Tarpit.MaxPerIP = 5
	cfg.Tarpit.InactivityTimeoutSeconds = 5 // longer than hard lifetime
	cfg.Tarpit.MaxLifetimeSeconds = 1

	log := logrus.New()
	log.SetOutput(&bytes.Buffer{})
	srv := &Server{
		Cfg:         cfg,
		Log:         log,
		HealthState: health.New(health.Config{FailThreshold: 3}),
		AcceptSem:   make(chan struct{}, 10),
		TarpitSem:   make(chan struct{}, 2),
		TarpitPerIP: make(map[string]int),
	}

	clientSide, serverSide := net.Pipe()
	defer clientSide.Close()
	go func() {
		tk := time.NewTicker(50 * time.Millisecond)
		defer tk.Stop()
		buf := make([]byte, 16)
		for {
			select {
			case <-stop:
				return
			case <-tk.C:
				_, _ = clientSide.Write([]byte{0x01})
				_ = clientSide.SetReadDeadline(time.Now().Add(10 * time.Millisecond))
				_, _ = clientSide.Read(buf)
			}
		}
	}()

	start := time.Now()
	srv.Tarpit(serverSide, []byte{0x16}, "198.51.100.1")
	elapsed := time.Since(start)
	if elapsed > 1800*time.Millisecond {
		t.Fatalf("Tarpit outlived MaxLifetimeSeconds=1s under trickle: elapsed=%v", elapsed)
	}
}

// TestServerTarpit_DoesNotStarveAcceptSem verifies HandleConnWithRelease frees
// AcceptSem before entering Tarpit and caps TarpitSem independently (Phase 880a, [MEM-01]).
func TestServerTarpit_DoesNotStarveAcceptSem(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	enteredTarpit := make(chan struct{}, 1)
	releaseTarpit := make(chan struct{})
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		enteredTarpit <- struct{}{}
		<-releaseTarpit
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	var port int
	fmt.Sscanf(portStr, "%d", &port)

	cfg := config.DefaultConfig()
	cfg.Proxy.MaxConnections = 5
	cfg.Tarpit.MaxActiveConnections = 5 // must be capped <= 20% (=1)
	cfg.Tarpit.MaxLifetimeSeconds = 5
	cfg.Tarpit.InactivityTimeoutSeconds = 5
	cfg.Proxy.TarpitHost = host
	cfg.Proxy.TarpitPort = config.FlexInt(port)
	enabled := true
	tlsParsed := true
	cfg.ConnectionPolicy = config.ConnectionPolicyConfig{
		Enabled: &enabled,
		Rules: []config.PolicyRuleConfig{
			{
				Name:   "force-tarpit",
				Action: "tarpit",
				Match: config.PolicyMatchYAML{
					TLSParsed: &tlsParsed,
				},
			},
		},
	}

	log := logrus.New()
	log.SetOutput(&bytes.Buffer{})
	p := security.NewPipeline(BuildPipelineConfig(cfg), nil, log)
	p.Sync = true

	srv := &Server{
		Cfg:         cfg,
		Log:         log,
		Pipeline:    p,
		HealthState: health.New(health.Config{FailThreshold: 3}),
		AcceptSem:   make(chan struct{}, 5),
		TarpitSem:   make(chan struct{}, effectiveTarpitCap(cfg)),
		TarpitPerIP: make(map[string]int),
	}
	if cap(srv.TarpitSem) > 1 {
		t.Fatalf("TarpitSem cap = %d, want <= 1 (<=20%% of MaxConnections=5)", cap(srv.TarpitSem))
	}

	// Simulate HandleConn holding 1 AcceptSem slot; releaseAccept must be called
	// BEFORE Tarpit returns so blocked tarpit connections never starve AcceptSem.
	srv.AcceptSem <- struct{}{}
	released := false
	cSide, sSide := net.Pipe()
	defer cSide.Close()
	go func() {
		_, _ = cSide.Write(makeMinimalTLS13ClientHelloWithSessionID())
	}()
	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.HandleConnWithRelease(context.Background(), sSide, func() {
			if !released {
				<-srv.AcceptSem
				released = true
			}
		})
	}()

	select {
	case <-enteredTarpit:
	case <-time.After(2 * time.Second):
		close(releaseTarpit)
		t.Fatal("connection never entered tarpit backend")
	}
	if got := len(srv.AcceptSem); got != 0 {
		close(releaseTarpit)
		t.Fatalf("AcceptSem slot remained occupied while blocked in Tarpit: len=%d", got)
	}
	close(releaseTarpit)
	<-done
}

// TestServerTarpit_IncrementsDialErrorMetric checks failed tarpit backend dials
// increment ja4proxy_tarpit_backend_errors_total (Phase 880a, [OBS-03]).
func TestServerTarpit_IncrementsDialErrorMetric(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Proxy.TarpitHost = "127.0.0.1"
	cfg.Proxy.TarpitPort = 1 // closed port
	cfg.Tarpit.MaxActiveConnections = 5
	cfg.Tarpit.MaxPerIP = 5

	log := logrus.New()
	log.SetOutput(&bytes.Buffer{})
	srv := &Server{
		Cfg:         cfg,
		Log:         log,
		HealthState: health.New(health.Config{FailThreshold: 3}),
		AcceptSem:   make(chan struct{}, 10),
		TarpitSem:   make(chan struct{}, 2),
		TarpitPerIP: make(map[string]int),
	}

	before := readCounter(t, metrics.TarpitBackendErrorsTotal)
	cSide, sSide := net.Pipe()
	defer cSide.Close()
	defer sSide.Close()
	srv.Tarpit(sSide, []byte{0x16}, "198.51.100.2")
	after := readCounter(t, metrics.TarpitBackendErrorsTotal)
	if after <= before {
		t.Fatalf("ja4proxy_tarpit_backend_errors_total did not increment: before=%v after=%v", before, after)
	}
}
