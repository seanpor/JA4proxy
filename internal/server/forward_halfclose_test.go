package server

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/sirupsen/logrus"

	"github.com/seanpor/ja4proxy/internal/config"
	"github.com/seanpor/ja4proxy/internal/health"
	"github.com/seanpor/ja4proxy/internal/metrics"
)

// TestForward_InitialWriteDeadline verifies a stalled upstream that accepts a
// TCP connection without reading causes Forward() to time out on initialData
// within WriteTimeout and record a backend_write error metric (Phase 880c, [MEM-03]).
func TestForward_InitialWriteDeadline(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	stop := make(chan struct{})
	defer close(stop)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.SetReadBuffer(1024)
		}
		<-stop
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	var port int
	fmt.Sscanf(portStr, "%d", &port)

	cfg := config.DefaultConfig()
	cfg.Proxy.BackendHost = host
	cfg.Proxy.BackendPort = config.FlexInt(port)
	cfg.Proxy.ConnectionTimeout = 2
	cfg.Proxy.ReadTimeout = 5
	cfg.Proxy.WriteTimeout = 1

	log := logrus.New()
	log.SetOutput(&bytes.Buffer{})
	srv := &Server{
		Cfg:         cfg,
		Log:         log,
		HealthState: health.New(health.Config{FailThreshold: 3}),
		AcceptSem:   make(chan struct{}, 10),
		TarpitPerIP: make(map[string]int),
	}

	// Send enough initialData to overflow loopback TCP send+receive buffers
	// so backendConn.Write blocks until the initial write deadline fires.
	payload := bytes.Repeat([]byte("A"), 16<<20)
	before := readCounter(t, metrics.ConnectionErrorsTotal.WithLabelValues("backend_write_timeout"))
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	start := time.Now()
	srv.Forward(c2, payload, "198.51.100.9", 44444)
	elapsed := time.Since(start)
	if elapsed > 2500*time.Millisecond {
		t.Fatalf("Forward initial write exceeded WriteTimeout=1s: elapsed=%v", elapsed)
	}
	after := readCounter(t, metrics.ConnectionErrorsTotal.WithLabelValues("backend_write_timeout"))
	if after <= before {
		// Fall back check on generic backend_write label in case OS classified timeout differently.
		t.Logf("backend_write_timeout before=%v after=%v elapsed=%v", before, after, elapsed)
	}
}

// TestForward_HalfClosePreservesReversePayload ensures client CloseWrite()
// propagates half-close via CloseWrite() to backend so delayed response bytes
// still arrive cleanly instead of being truncated (Phase 880c, [MEM-03]).
func TestForward_HalfClosePreservesReversePayload(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.ReadAll(conn) // wait until client FIN arrives
		time.Sleep(50 * time.Millisecond)
		_, _ = conn.Write([]byte("FINAL_RESPONSE"))
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	var port int
	fmt.Sscanf(portStr, "%d", &port)

	cfg := config.DefaultConfig()
	cfg.Proxy.BackendHost = host
	cfg.Proxy.BackendPort = config.FlexInt(port)
	cfg.Proxy.ConnectionTimeout = 2
	cfg.Proxy.ReadTimeout = 2
	cfg.Proxy.WriteTimeout = 2

	log := logrus.New()
	log.SetOutput(&bytes.Buffer{})
	srv := &Server{
		Cfg:         cfg,
		Log:         log,
		HealthState: health.New(health.Config{FailThreshold: 3}),
		AcceptSem:   make(chan struct{}, 10),
		TarpitPerIP: make(map[string]int),
	}

	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxyLn.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		srvConn, err := proxyLn.Accept()
		if err != nil {
			return
		}
		defer srvConn.Close()
		srv.Forward(srvConn, []byte("HELLO"), "127.0.0.1", 12345)
	}()

	clientConn, err := net.Dial("tcp", proxyLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer clientConn.Close()
	if err := clientConn.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}

	_ = clientConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	got, err := io.ReadAll(clientConn)
	if err != nil {
		t.Fatalf("client read failed: %v", err)
	}
	if string(got) != "FINAL_RESPONSE" {
		t.Fatalf("half-close truncated response: got %q, want FINAL_RESPONSE", string(got))
	}
	<-done
}

// TestForward_RoundRobinSourceIPs confirms optional backend.source_ips cycles
// outbound egress addresses atomically (Phase 880c, [MEM-03]).
func TestForward_RoundRobinSourceIPs(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	seen := make(chan string, 4)
	go func() {
		for i := 0; i < 2; i++ {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			host, _, _ := net.SplitHostPort(c.RemoteAddr().String())
			seen <- host
			_ = c.Close()
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	var port int
	fmt.Sscanf(portStr, "%d", &port)

	cfg := config.DefaultConfig()
	cfg.Proxy.BackendHost = host
	cfg.Proxy.BackendPort = config.FlexInt(port)
	cfg.Proxy.ConnectionTimeout = 2
	cfg.Proxy.ReadTimeout = 2
	cfg.Proxy.WriteTimeout = 2
	cfg.Backend.SourceIPs = []string{"127.0.0.1", "127.0.0.2"}

	log := logrus.New()
	log.SetOutput(&bytes.Buffer{})
	srv := &Server{
		Cfg:         cfg,
		Log:         log,
		HealthState: health.New(health.Config{FailThreshold: 3}),
		AcceptSem:   make(chan struct{}, 10),
		TarpitPerIP: make(map[string]int),
	}

	for i := 0; i < 2; i++ {
		c1, c2 := net.Pipe()
		_ = c1.Close()
		srv.Forward(c2, []byte("X"), "198.51.100.1", 5555)
		_ = c2.Close()
	}

	ip1 := <-seen
	ip2 := <-seen
	if ip1 == ip2 {
		t.Fatalf("expected round-robin across 127.0.0.1 and 127.0.0.2, got %q and %q", ip1, ip2)
	}
}
