package main

import (
	"context"
	"io"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/seanpor/ja4proxy/internal/config"
	redisclient "github.com/seanpor/ja4proxy/internal/redis"
	"github.com/seanpor/ja4proxy/internal/testutil/tlsfixture"
)

// TestHandleConn_ZeroSocketAndTimerLeaks runs unconditionally in default CI
// (no soak build tag) with zero runtime_pollWait or time.Sleep exclusions
// (Phase 884b, [TEST-03]).
func TestHandleConn_ZeroSocketAndTimerLeaks(t *testing.T) {
	// Line 1: snapshot baseline goroutines BEFORE starting servers or Redis.
	cur := goleak.IgnoreCurrent()
	defer goleak.VerifyNone(t, cur)

	echoAddr, cleanupEcho := startEchoServer(t)
	defer cleanupEcho()

	prx, mr, cfg := newTestProxy(t)
	host, portStr, _ := net.SplitHostPort(echoAddr)
	port, _ := strconv.Atoi(portStr)
	cfg.Proxy.BackendHost = host
	cfg.Proxy.BackendPort = config.FlexInt(port)
	cfg.Proxy.ReadTimeout = 1
	cfg.Proxy.WriteTimeout = 1
	cfg.Proxy.ConnectionTimeout = 2
	cfg.Tarpit.MaxLifetimeSeconds = 1
	cfg.Tarpit.InactivityTimeoutSeconds = 1
	if prx.Server != nil {
		prx.Cfg = cfg
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	var srvWG sync.WaitGroup
	var acceptWG sync.WaitGroup
	acceptWG.Add(1)
	go func() {
		defer acceptWG.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			srvWG.Add(1)
			go func(c net.Conn) {
				defer srvWG.Done()
				prx.handleConn(ctx, c)
			}(conn)
		}
	}()

	hello := tlsfixture.Build(tlsfixture.Spec{
		LegacyVersion: 0x0303,
		SNI:           "leak-gate.example.com",
		ALPN:          []string{"h2"},
		SupportedVers: []uint16{0x0304},
	})
	payload := append(append([]byte(nil), hello...), []byte{0x17, 0x03, 0x03, 0x00, 0x04, 'p', 'i', 'n', 'g'}...)
	addr := ln.Addr().String()

	var cliWG sync.WaitGroup
	const workers = 16
	const perWorker = 10 // 160 mixed connections
	for w := 0; w < workers; w++ {
		cliWG.Add(1)
		go func(id int) {
			defer cliWG.Done()
			for i := 0; i < perWorker; i++ {
				conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
				if err != nil {
					continue
				}
				switch (id + i) % 4 {
				case 0: // Normal TLS 1.3 ClientHello + payload round-trip
					_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
					_, _ = conn.Write(payload)
					buf := make([]byte, len(payload))
					_, _ = io.ReadFull(conn, buf)
				case 1: // Fragmented 2-chunk ClientHello
					_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
					_, _ = conn.Write(payload[:7])
					time.Sleep(1 * time.Millisecond)
					_, _ = conn.Write(payload[7:])
					buf := make([]byte, len(payload))
					_, _ = io.ReadFull(conn, buf)
				case 2: // Slowloris truncated ClientHello that hits ReadTimeout
					_, _ = conn.Write(hello[:5])
					_ = conn.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
					_, _ = conn.Read(make([]byte, 16))
				case 3: // Immediate abortive RST
					_, _ = conn.Write(hello[:12])
					if tc, ok := conn.(*net.TCPConn); ok {
						_ = tc.SetLinger(0)
					}
				}
				_ = conn.Close()
			}
		}(w)
	}

	cliWG.Wait()
	cancel()
	_ = ln.Close()
	acceptWG.Wait()
	srvWG.Wait()
	if prx.redis != nil {
		_ = prx.redis.Close()
	}
	mr.Close()
}

// TestBackgroundWorkersAndTarpit_ZeroGoroutineLeaks verifies that starting
// Pipeline background workers, PubSubHandler, and driving a tarpit connection
// exits with zero leaked goroutines on context cancellation.
func TestBackgroundWorkersAndTarpit_ZeroGoroutineLeaks(t *testing.T) {
	cur := goleak.IgnoreCurrent()
	defer goleak.VerifyNone(t, cur)

	tarpitAddr, cleanupTarpit := startDiscardServer(t)
	prx, mr, cfg := newTestProxy(t)
	host, portStr, _ := net.SplitHostPort(tarpitAddr)
	port, _ := strconv.Atoi(portStr)
	cfg.Proxy.TarpitHost = host
	cfg.Proxy.TarpitPort = config.FlexInt(port)
	cfg.Tarpit.MaxActiveConnections = 4
	cfg.Tarpit.MaxPerIP = 2
	cfg.Tarpit.MaxLifetimeSeconds = 1
	cfg.Tarpit.InactivityTimeoutSeconds = 1
	cfg.Tarpit.OverflowAction = "block"
	if prx.Server != nil {
		prx.Cfg = cfg
	}
	prx.cfg = cfg

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup

	prx.pipeline.StartBackgroundWorkers(ctx)

	ps := redisclient.NewPubSubHandler(prx.redis, prx.log, func() {}, func() {})
	ps.SetAllowUnsigned(true)
	wg.Add(1)
	go func() {
		defer wg.Done()
		ps.Run(ctx)
	}()

	hello := tlsfixture.Build(tlsfixture.Spec{
		LegacyVersion: 0x0303,
		SNI:           "tarpit-leak.example.com",
		ALPN:          []string{"http/1.1"},
		SupportedVers: []uint16{0x0303},
	})
	clientConn, proxyConn := net.Pipe()
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer proxyConn.Close()
		prx.tarpit(proxyConn, hello, "198.51.100.77")
	}()

	time.Sleep(150 * time.Millisecond)
	_ = clientConn.Close()
	cancel()
	wg.Wait()
	cleanupTarpit()
	// Allow pipeline background workers bound to ctx a brief tick to unwind.
	time.Sleep(50 * time.Millisecond)
	if prx.redis != nil {
		_ = prx.redis.Close()
	}
	mr.Close()
}
