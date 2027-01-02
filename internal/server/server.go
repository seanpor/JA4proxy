package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/oschwald/geoip2-golang"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/sirupsen/logrus"

	"github.com/seanpor/ja4proxy/internal/config"
	"github.com/seanpor/ja4proxy/internal/health"
	"github.com/seanpor/ja4proxy/internal/metrics"
	proxypkg "github.com/seanpor/ja4proxy/internal/proxy"
	redisclient "github.com/seanpor/ja4proxy/internal/redis"
	"github.com/seanpor/ja4proxy/internal/security"
	tlsparse "github.com/seanpor/ja4proxy/internal/tls"
	webhook "github.com/seanpor/ja4proxy/internal/webhook"
)

type Server struct {
	Cfg        *config.Config
	CfgPath    string
	Log        *logrus.Logger
	Pipeline   *security.Pipeline
	Redis      *redisclient.Client
	PubSub     *redisclient.PubSubHandler
	GeoIP      *geoip2.Reader
	Dispatcher *webhook.Dispatcher

	ActiveConns int64
	Mu          sync.RWMutex

	// reloadMu serialises Server.Reload (phase-875c): concurrent SIGHUP and
	// pub-sub reloads must not interleave their compile/validate/swap steps.
	reloadMu sync.Mutex

	// geoIPMu guards GeoIP against concurrent Reload swaps (Phase 875).
	// LookupCountry takes RLock; Reload takes Lock to swap the reader and
	// safely close the old one.
	geoIPMu sync.RWMutex

	AcceptSem chan struct{}
	TarpitSem chan struct{}
	egressIdx atomic.Uint64
	draining  atomic.Bool

	healthDeepMu     sync.Mutex
	healthDeepCache  []byte
	healthDeepExpiry time.Time

	TarpitConcurrent int
	TarpitPerIP      map[string]int
	TarpitMu         sync.Mutex

	TrustedCIDRs   []string
	TrustedCIDRsMu sync.RWMutex

	HealthState *health.State

	StreamEventQueue       chan []byte
	StreamHMACSecret       string
	NodeID                 string
	ConnSeq                uint64
	BuffersReturnedEarly   int64
	lastAcceptOverflowNano int64

	// Lowercase field aliases for backwards compatibility with tests in package main
	cfg              *config.Config
	cfgPath          string
	log              *logrus.Logger
	pipeline         *security.Pipeline
	redis            *redisclient.Client
	geoIP            *geoip2.Reader
	dispatcher       *webhook.Dispatcher
	activeConns      int64
	acceptSem        chan struct{}
	tarpitPerIP      map[string]int
	trustedCIDRs     []string
	healthState      *health.State
	streamEventQueue chan []byte
	streamHMACSecret string
	nodeID           string
}

func New(cfg *config.Config, log *logrus.Logger) (*Server, error) {
	return NewWithConfigPath(cfg, "", log)
}

func NewWithConfigPath(cfg *config.Config, cfgPath string, log *logrus.Logger) (*Server, error) {
	if err := config.ValidateRedisAuth(cfg); err != nil {
		return nil, err
	}
	if err := config.ValidateMetricsAccess(cfg); err != nil {
		return nil, err
	}
	CheckAndLogRedisACL(cfg, log)
	if err := config.ValidateRedisACLConsistency(cfg); err != nil {
		return nil, err
	}

	redisUsername := config.ResolveRedisUsername(cfg)
	if log != nil {
		log.WithFields(logrus.Fields{
			"finding":  "JA4PROXY-2026-0052",
			"username": redisUsername,
			"acl_mode": config.CheckRedisACLStatus(cfg).String(),
		}).Info("Redis effective ACL username resolved")
	}

	redisCfg := redisclient.Config{
		Host:             cfg.Redis.Host,
		Port:             cfg.Redis.Port.Int(),
		UnixSocketPath:   cfg.Redis.UnixSocketPath,
		MasterName:       cfg.Redis.MasterName,
		Sentinels:        cfg.Redis.Sentinels,
		DB:               cfg.Redis.DB,
		Password:         cfg.Redis.Password,
		Username:         redisUsername,
		SSL:              cfg.Redis.SSL,
		Timeout:          time.Duration(cfg.Redis.Timeout.Int()) * time.Second,
		IntegrityKeyFile: cfg.Sync.IntegrityKeyFile,
	}
	rc := redisclient.New(redisCfg, log)

	if cfg.Sync.DCID != "" && os.Getenv("JA4PROXY_ENABLE_SYNC") == "true" {
		syncStream := fmt.Sprintf("ja4proxy:dc:%s:sync:out", cfg.Sync.DCID)
		rc.EnableSync(syncStream)
	}

	pipelineCfg := BuildPipelineConfig(cfg)
	p := security.NewPipeline(pipelineCfg, rc, log)
	if rc != nil {
		rc.SetCircuitGate(p.CircuitBreakerAllow)
	}

	// Phase 875c: open GeoIP and run the country-rule fail-closed check BEFORE
	// spawning background work, so an aborted cold start leaks nothing.
	var geoReader *geoip2.Reader
	if cfg.GeoIP.DBPath != "" {
		if reader, err := OpenGeoIPDatabase(cfg.GeoIP.DBPath, log); err == nil {
			geoReader = reader
		} else if log != nil {
			log.WithError(err).Warn("proxy: failed to open GeoIP DB; country lookup disabled")
		}
	}
	if err := checkGeoIPForCountryRules(cfg, geoReader); err != nil {
		_ = rc.Close()
		return nil, err
	}

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		SeedSecurityLists(ctx, rc, cfg)
		LoadSecurityListsWithConfig(ctx, rc, p, cfg)
	}()

	maxConns := cfg.Proxy.MaxConnections
	if maxConns <= 0 {
		maxConns = 10000
	}

	var disp *webhook.Dispatcher
	if cfg.Webhooks.Enabled && rc != nil {
		endpoints := make([]webhook.WebhookEndpoint, len(cfg.Webhooks.Endpoints))
		for i, e := range cfg.Webhooks.Endpoints {
			endpoints[i] = webhook.WebhookEndpoint{
				ID:                  e.ID,
				URL:                 e.URL,
				Secret:              e.Secret,
				Events:              e.Events,
				RetryAttempts:       e.RetryAttempts,
				RetryBackoffSeconds: e.RetryBackoffSeconds,
				TimeoutSeconds:      e.TimeoutSeconds,
			}
		}
		dispatcherCfg := webhook.DispatcherConfig{
			Endpoints:      endpoints,
			StreamKey:      cfg.Webhooks.StreamKey,
			DLQStreamKey:   cfg.Webhooks.DLQKey,
			RetryAttempts:  3,
			RetryBackoff:   5 * time.Second,
			TimeoutSeconds: 30,
		}
		var err error
		disp, err = webhook.NewDispatcher(dispatcherCfg, rc.Raw(), log)
		if err != nil && log != nil {
			log.WithError(err).Warn("proxy: webhook dispatcher init failed; webhooks disabled")
		}
	}

	queueCap := cfg.Webhooks.StreamQueueCapacity
	if queueCap <= 0 {
		queueCap = 4096
	}
	eventQueue := make(chan []byte, queueCap)
	hostname, _ := os.Hostname()
	derivedID := DeriveNodeID(hostname)

	initialTrusted := config.BuildTrustedCIDRs(cfg)
	srv := &Server{
		Cfg:              cfg,
		CfgPath:          cfgPath,
		Log:              log,
		Pipeline:         p,
		Redis:            rc,
		GeoIP:            geoReader,
		Dispatcher:       disp,
		AcceptSem:        make(chan struct{}, maxConns),
		TarpitSem:        make(chan struct{}, effectiveTarpitCap(cfg)),
		TarpitPerIP:      make(map[string]int),
		TrustedCIDRs:     initialTrusted,
		HealthState:      health.New(health.Config{FailThreshold: 3}),
		StreamEventQueue: eventQueue,
		StreamHMACSecret: cfg.Webhooks.StreamHMACSecret,
		NodeID:           derivedID,

		// Sync lower-case fields
		cfg:              cfg,
		cfgPath:          cfgPath,
		log:              log,
		pipeline:         p,
		redis:            rc,
		geoIP:            geoReader,
		dispatcher:       disp,
		acceptSem:        make(chan struct{}, maxConns),
		tarpitPerIP:      make(map[string]int),
		trustedCIDRs:     initialTrusted,
		healthState:      health.New(health.Config{FailThreshold: 3}),
		streamEventQueue: eventQueue,
		streamHMACSecret: cfg.Webhooks.StreamHMACSecret,
		nodeID:           derivedID,
	}

	// Phase 879b ([STATE-02]): wire PubSubHandler for instant dial, ban, and
	// security-list updates (started in Serve).
	if rc != nil {
		ps := redisclient.NewPubSubHandler(
			rc,
			log,
			func() { _ = srv.Reload() },
			func() {
				srv.Mu.RLock()
				cur := srv.Cfg
				srv.Mu.RUnlock()
				LoadSecurityListsWithConfig(context.Background(), srv.Redis, srv.Pipeline, cur)
			},
		)
		ps.SetHMACSecret(cfg.Redis.PubSubHMACSecret)
		ps.OnDialChange = func(val string) {
			if d, err := strconv.ParseInt(strings.TrimSpace(val), 10, 8); err == nil && d >= 0 && d <= 100 {
				srv.Pipeline.SetCachedDial(int(d))
			} else {
				srv.Pipeline.SetCachedDial(srv.Redis.GetDial(context.Background()))
			}
		}
		ps.OnBanChange = func(val string) {
			val = strings.TrimSpace(val)
			if strings.HasPrefix(val, "del:") {
				srv.Pipeline.DeleteLocalBan(strings.TrimPrefix(val, "del:"))
				return
			}
			if idx := strings.IndexByte(val, '='); idx > 0 {
				srv.Pipeline.SetLocalBan(val[:idx], val[idx+1:], 0)
				return
			}
			if val != "" {
				srv.Pipeline.SetLocalBan(val, "manual", 0)
			}
		}
		srv.PubSub = ps
	}

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		srv.ReloadTrustedCIDRs(ctx, cfg)
	}()

	// Phase 875c: the async scoring worker publishes the FINAL event here.
	// HandleConn emits EventPhaseProvisional for Deferred results (the stub
	// returned before scoring), so without this hook the real score, signals
	// and provenance would never reach the SIEM. Read Cfg under Mu.RLock —
	// Reload swaps the pointer. Must be registered before Serve starts the
	// background workers.
	p.OnScored = func(conn *security.ConnectionContext, result *security.PipelineResult) {
		srv.Mu.RLock()
		c := srv.Cfg
		srv.Mu.RUnlock()
		backend := ""
		if c != nil {
			backend = c.Proxy.BackendHost
		}
		srv.EmitConnectionEvent(conn, result, backend, EventPhaseFinal)
	}

	return srv, nil
}

func (s *Server) Start(ctx context.Context) error {
	s.Serve(ctx)
	return nil
}

func (s *Server) Serve(ctx context.Context) {
	s.Mu.RLock()
	cfg := s.Cfg
	s.Mu.RUnlock()

	var bgWG sync.WaitGroup
	// Phase 875c (PHASE_875.md :276): start the async scoring workers — and
	// the bounded beaconing/audit/enrichment workers — bound to the serve
	// context. OnScored was registered by NewWithConfigPath. Nothing else in
	// production starts these: without this call queued connections were
	// never scored and workChan eventually saturated to fail-open. Nil-guard
	// for minimal test servers constructed without a pipeline.
	if s.Pipeline != nil {
		s.Pipeline.StartBackgroundWorkers(ctx)
	}
	if s.PubSub != nil {
		bgWG.Add(1)
		go func() {
			defer bgWG.Done()
			s.PubSub.Run(ctx)
		}()
	}
	if s.Dispatcher != nil {
		bgWG.Add(1)
		go func() {
			defer bgWG.Done()
			s.Dispatcher.Run(ctx)
		}()
	}
	s.StartStreamEventWorkers(ctx)
	bgWG.Add(1)
	go func() {
		defer bgWG.Done()
		s.StartIntegrityWorker(ctx)
	}()

	if s.Redis != nil {
		bgWG.Add(1)
		go func() {
			defer bgWG.Done()
			hostname, _ := os.Hostname()
			key := "proxy:heartbeat:" + hostname
			t := time.NewTicker(60 * time.Second)
			defer t.Stop()
			s.Redis.Set(ctx, key, fmt.Sprintf("%d", time.Now().Unix()), 90*time.Second)
			for {
				select {
				case <-ctx.Done():
					delCtx, delCancel := context.WithTimeout(context.Background(), 2*time.Second)
					s.Redis.Raw().Del(delCtx, key)
					delCancel()
					return
				case <-t.C:
					s.Redis.Set(ctx, key, fmt.Sprintf("%d", time.Now().Unix()), 90*time.Second)
				}
			}
		}()
	}

	if cfg.Metrics.Enabled {
		bgWG.Add(1)
		go func() {
			defer bgWG.Done()
			authedMux := http.NewServeMux()
			authedMux.Handle("/metrics", promhttp.Handler())
			authedMux.HandleFunc("/health", s.HandleHealth)
			authedMux.HandleFunc("/health/deep", s.HandleHealthDeep)
			authedMux.HandleFunc("/metrics/summary", s.HandleMetricsSummary)
			var authedHandler http.Handler = authedMux
			if cfg.Metrics.RateLimitRPS > 0 {
				limiter := NewMetricsRateLimiter(cfg.Metrics.RateLimitRPS, cfg.Metrics.RateLimitBurst)
				authedHandler = MetricsRateLimitMiddleware(authedHandler, limiter, s.Log)
			}
			// Auth strictly wraps rate limiting so unauthenticated floods never
			// exhaust the limiter and lock out authenticated Prometheus scrapes.
			authedHandler = MetricsAuthMiddleware(authedHandler, cfg.Metrics.AuthToken)

			rootMux := http.NewServeMux()
			rootMux.HandleFunc("/livez", s.HandleLivez)
			rootMux.HandleFunc("/readyz", s.HandleReadyz)
			rootMux.Handle("/", authedHandler)
			handler := rootMux
			bindHost := cfg.Metrics.BindHost
			if bindHost == "" {
				bindHost = "127.0.0.1"
			}
			addr := fmt.Sprintf("%s:%d", bindHost, cfg.Metrics.Port.Int())
			if s.Log != nil {
				s.Log.WithField("addr", addr).Info("proxy: metrics server listening")
			}
			srv := &http.Server{Addr: addr, Handler: handler, ReadTimeout: 10 * time.Second}
			shutdownDone := make(chan struct{})
			go func() {
				defer close(shutdownDone)
				<-ctx.Done()
				shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				if err := srv.Shutdown(shutdownCtx); err != nil && s.Log != nil {
					s.Log.WithError(err).Warn("metrics server shutdown error")
				}
			}()
			if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed && s.Log != nil {
				s.Log.WithError(err).Warn("metrics server error")
			}
			<-shutdownDone
		}()
	}

	addr := fmt.Sprintf("%s:%d", cfg.Proxy.BindHost, cfg.Proxy.BindPort.Int())
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		if s.Log != nil {
			s.Log.WithError(err).Fatal("failed to listen")
		}
		return
	}
	if s.Log != nil {
		s.Log.WithField("addr", addr).Info("proxy: listening")
	}

	_ = s.ServeListener(ctx, ln)
	bgWG.Wait()
}

func (s *Server) ServeListener(ctx context.Context, ln net.Listener) error {
	go func() {
		<-ctx.Done()
		ln.Close()
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				return nil
			default:
				if s.Log != nil {
					s.Log.WithError(err).Warn("proxy: accept error")
				}
				continue
			}
		}
		if !s.AdmitConn(conn) {
			continue
		}
		atomic.AddInt64(&s.ActiveConns, 1)
		atomic.AddInt64(&s.activeConns, 1)
		go func() {
			var released atomic.Bool
			releaseAccept := func() {
				if released.CompareAndSwap(false, true) {
					<-s.AcceptSem
				}
			}
			defer releaseAccept()
			defer func() {
				if r := recover(); r != nil {
					if s.Log != nil {
						s.Log.WithField("panic", r).Error("handler recovered from panic")
					}
					metrics.HandlerPanicsTotal.Inc()
				}
			}()
			s.HandleConnWithRelease(ctx, conn, releaseAccept)
		}()
	}
}

func (s *Server) AdmitConn(conn net.Conn) bool {
	select {
	case s.AcceptSem <- struct{}{}:
		return true
	default:
		metrics.ConnectionErrorsTotal.WithLabelValues("accept_overflow").Inc()
		now := time.Now().UnixNano()
		last := atomic.LoadInt64(&s.lastAcceptOverflowNano)
		if now-last > int64(time.Second) {
			if atomic.CompareAndSwapInt64(&s.lastAcceptOverflowNano, last, now) {
				if s.Log != nil {
					s.Log.WithField("remote", conn.RemoteAddr().String()).
						Warn("proxy: accept-loop at capacity; dropping connection")
				}
			}
		}
		_ = conn.Close()
		return false
	}
}

// TryAcquireAccept performs a non-blocking reservation on AcceptSem for
// callers (such as tarpit overflow-to-allow) that previously released their
// slot and need to re-admit before forwarding. Returns an idempotent release
// function and true on success.
func (s *Server) TryAcquireAccept() (func(), bool) {
	if s.AcceptSem == nil {
		return func() {}, true
	}
	select {
	case s.AcceptSem <- struct{}{}:
		var once sync.Once
		return func() {
			once.Do(func() {
				<-s.AcceptSem
			})
		}, true
	default:
		metrics.ConnectionErrorsTotal.WithLabelValues("accept_overflow").Inc()
		return nil, false
	}
}

// LookupCountry resolves the ISO-3166 alpha-2 country code for ip using the
// loaded GeoIP database. It takes geoIPMu.RLock so a concurrent Reload cannot
// swap the reader out from under the lookup. Returns ("", nil) when no GeoIP
// database is loaded (fail-open: callers treat empty country as unknown).
func (s *Server) LookupCountry(ip net.IP) string {
	s.geoIPMu.RLock()
	reader := s.GeoIP
	s.geoIPMu.RUnlock()
	if reader == nil || len(ip) == 0 {
		return ""
	}
	record, err := reader.Country(ip)
	if err != nil || record == nil {
		return ""
	}
	return record.Country.IsoCode
}

func (s *Server) HandleConn(ctx context.Context, clientConn net.Conn) {
	s.HandleConnWithRelease(ctx, clientConn, nil)
}

func (s *Server) HandleConnWithRelease(ctx context.Context, clientConn net.Conn, releaseAccept func()) {
	s.Mu.RLock()
	cfg := s.Cfg
	s.Mu.RUnlock()
	metrics.ActiveConnections.Inc()
	defer func() {
		metrics.ActiveConnections.Dec()
		atomic.AddInt64(&s.ActiveConns, -1)
		atomic.AddInt64(&s.activeConns, -1)
		clientConn.Close()
	}()

	bp := BufferPool.Get().(*[]byte)
	buf := *bp
	returnedBuf := false
	defer func() {
		if !returnedBuf {
			BufferPool.Put(bp)
		}
	}()

	_ = clientConn.SetReadDeadline(time.Now().Add(time.Duration(cfg.Proxy.ReadTimeout) * time.Second))
	n, err := clientConn.Read(buf)
	_ = clientConn.SetReadDeadline(time.Time{})
	if err != nil || n == 0 {
		if err != nil {
			metrics.ConnectionErrorsTotal.WithLabelValues(ClassifyConnError("client_read", err)).Inc()
		}
		return
	}
	data := buf[:n]

	ipStr, ipNet := RemoteIP(clientConn)
	connCtx := &security.ConnectionContext{
		ClientIP:     ipStr,
		ParsedIP:     ipNet,
		ClientPort:   RemotePort(clientConn),
		ConnectionID: s.NextConnectionID(),
	}

	if cfg.Proxy.ProxyProtocol {
		data = s.ReassembleProxyHeader(clientConn, data, buf)
		socketIP, _ := RemoteIP(clientConn)
		trusted := cfg.UpstreamTrustEnabled() && proxypkg.IsTrustedProxySourceCIDRs(socketIP, s.GetTrustedCIDRs())
		stripped := false
		if realIP, ok, hdrLen := proxypkg.ReadProxyProtocolV2WithLength(data); ok {
			if trusted && realIP != "" {
				connCtx.ClientIP = realIP
				connCtx.ParsedIP = net.ParseIP(realIP)
			} else if !trusted {
				metrics.ProxyProtocolUntrustedTotal.Inc()
				metrics.ProxyProtocolParserEvents.WithLabelValues("spoof_stripped").Inc()
				if s.Log != nil {
					s.Log.WithField("remote", socketIP).Warn("proxy: untrusted PROXY v2 header stripped")
				}
			}
			// JA4PROXY-2026-0135: compact the remainder back to buf[0] so the
			// stripped header bytes are not re-prepended by downstream
			// buf-offset arithmetic (ReassembleClientHello reads into
			// buf[len(data):...] and re-slices buf[:offset+m]).
			n := copy(buf, data[hdrLen:])
			data = buf[:n]
			stripped = true
		} else if realIP, ok := proxypkg.ReadProxyProtocol(data); ok {
			if trusted && realIP != "" {
				connCtx.ClientIP = realIP
				connCtx.ParsedIP = net.ParseIP(realIP)
			} else if !trusted {
				metrics.ProxyProtocolUntrustedTotal.Inc()
				metrics.ProxyProtocolParserEvents.WithLabelValues("spoof_stripped").Inc()
				if s.Log != nil {
					s.Log.WithField("remote", socketIP).Warn("proxy: untrusted PROXY v1 header stripped")
				}
			}
			if idx := strings.Index(string(data), "\r\n"); idx != -1 {
				// JA4PROXY-2026-0135: compact the remainder back to buf[0]
				// (same rationale as the v2 strip above).
				n := copy(buf, data[idx+2:])
				data = buf[:n]
			}
			stripped = true
		}

		if stripped {
			if _, ok, _ := proxypkg.ReadProxyProtocolV2WithLength(data); ok {
				metrics.ProxyProtocolParserEvents.WithLabelValues("smuggling_blocked").Inc()
				metrics.ConnectionErrorsTotal.WithLabelValues("proxy_protocol_smuggling").Inc()
				if s.Log != nil {
					s.Log.WithField("remote", socketIP).Warn("proxy: chained PROXY v2 header rejected as smuggling attempt")
				}
				return
			}
			if _, ok := proxypkg.ReadProxyProtocol(data); ok {
				metrics.ProxyProtocolParserEvents.WithLabelValues("smuggling_blocked").Inc()
				metrics.ConnectionErrorsTotal.WithLabelValues("proxy_protocol_smuggling").Inc()
				if s.Log != nil {
					s.Log.WithField("remote", socketIP).Warn("proxy: chained PROXY v1 header rejected as smuggling attempt")
				}
				return
			}
		}
	}

	if len(data) == 0 {
		_ = clientConn.SetReadDeadline(time.Now().Add(time.Duration(cfg.Proxy.ReadTimeout) * time.Second))
		n, err := clientConn.Read(buf)
		_ = clientConn.SetReadDeadline(time.Time{})
		if err != nil || n == 0 {
			if err != nil {
				metrics.ConnectionErrorsTotal.WithLabelValues(ClassifyConnError("client_read_post_proxy_hdr", err)).Inc()
			}
			return
		}
		data = buf[:n]

		// Multi-packet PROXY smuggling check (JA4PROXY-2026-0110):
		// When packet 1 contained only the first PROXY header, len(data) was 0.
		// If packet 2 begins with another PROXY header, reject it immediately.
		if cfg.Proxy.ProxyProtocol {
			if _, ok, _ := proxypkg.ReadProxyProtocolV2WithLength(data); ok {
				metrics.ProxyProtocolParserEvents.WithLabelValues("smuggling_blocked").Inc()
				metrics.ConnectionErrorsTotal.WithLabelValues("proxy_protocol_smuggling").Inc()
				if s.Log != nil {
					s.Log.WithField("remote", connCtx.ClientIP).Warn("proxy: multi-packet chained PROXY v2 header rejected as smuggling attempt")
				}
				return
			}
			if _, ok := proxypkg.ReadProxyProtocol(data); ok {
				metrics.ProxyProtocolParserEvents.WithLabelValues("smuggling_blocked").Inc()
				metrics.ConnectionErrorsTotal.WithLabelValues("proxy_protocol_smuggling").Inc()
				if s.Log != nil {
					s.Log.WithField("remote", connCtx.ClientIP).Warn("proxy: multi-packet chained PROXY v1 header rejected as smuggling attempt")
				}
				return
			}
		}
	}

	if cfg.Security.ProtocolLockdownEnabled() && len(data) >= 1 && data[0] != 0x16 {
		metrics.ConnectionErrorsTotal.WithLabelValues("non_tls_dropped").Inc()
		if s.Log != nil {
			s.Log.WithFields(logrus.Fields{
				"client_ip":     connCtx.ClientIP,
				"first_byte":    fmt.Sprintf("0x%02x", data[0]),
				"bytes_sampled": len(data),
			}).Warn("proxy: non-TLS content type on TLS listener; dropping (JA4PROXY-2026-0011)")
		}
		return
	}

	data = s.ReassembleClientHello(clientConn, data, buf)

	// JA4PROXY-2026-0135: re-verify protocol lockdown after post-PROXY reads
	// and reassembly. A non-0x16 first byte that surfaced only after the
	// PROXY strip or fragment reassembly must still be dropped, and a
	// fail-closed reassembly signal (empty data under lockdown) drops too.
	if cfg.Security.ProtocolLockdownEnabled() && (len(data) == 0 || data[0] != 0x16) {
		metrics.ConnectionErrorsTotal.WithLabelValues("non_tls_dropped").Inc()
		if s.Log != nil {
			s.Log.WithFields(logrus.Fields{
				"client_ip":     connCtx.ClientIP,
				"bytes_sampled": len(data),
			}).Warn("proxy: non-TLS content type after reassembly; dropping (Phase 875a)")
		}
		return
	}

	// JA4PROXY-2026-0137: GeoIP lookup must not depend on ClientHello parse
	// success — country rules apply to unparsed and non-TLS connections too.
	// Phase 875: also normalise the post-PROXY client address for the policy
	// engine's cidr predicate. Unmap strips the ::ffff: IPv4-in-IPv6 form;
	// WithZone drops any zone so CIDR comparison is exact. LookupCountry
	// takes geoIPMu.RLock internally (safe against Reload swaps).
	if len(connCtx.ParsedIP) > 0 {
		if addr, ok := netip.AddrFromSlice(connCtx.ParsedIP); ok {
			connCtx.ClientAddr = addr.Unmap().WithZone("")
		}
	}
	connCtx.Country = s.LookupCountry(connCtx.ParsedIP)

	if len(data) >= 5 && data[0] == 0x16 {
		helloInfo, parseErr := tlsparse.ParseClientHello(data)
		if parseErr == nil {
			PopulateTLSFingerprints(connCtx, helloInfo)
		} else {
			metrics.TLSParseErrorsTotal.WithLabelValues(classifyTLSParseError(parseErr)).Inc()
		}
	}

	// Phase 878a: track TCPAnalyzer lifecycle counters in Redis (concurrent,
	// session resumption, return visitor) using the immutable post-PROXY IP so
	// panics or early returns always decrement concurrent:<ip>.
	connStart := time.Now()
	trackedIP := connCtx.ClientIP
	recordSession := cfg.TCPAnalyzer.Enabled && cfg.TCPAnalyzer.SessionResumptionEnabled
	recordRV := cfg.TCPAnalyzer.Enabled && cfg.TCPAnalyzer.ReturnVisitorEnabled
	connAllowed := false
	if s.Redis != nil && trackedIP != "" && (cfg.TCPAnalyzer.Enabled || cfg.TCPAnalyzer.ConcurrencyEnabled) {
		s.Redis.RecordConnOpen(ctx, trackedIP)
		defer func() {
			s.Redis.RecordConnClose(context.Background(), trackedIP, recordSession, connCtx.SessionResumed, recordRV, connAllowed)
		}()
	}

	// JA4PROXY-2026-0114: Deep-copy initialData and return 32KB buffer to BufferPool early.
	// Prevents holding bp across the entire lifespan of forwarded connections (Forward's wg.Wait).
	initialData := append([]byte(nil), data...)
	BufferPool.Put(bp)
	returnedBuf = true
	atomic.AddInt64(&s.BuffersReturnedEarly, 1)

	startPipeline := time.Now()
	result := s.Pipeline.Process(ctx, connCtx)
	metrics.PipelineDurationSeconds.Observe(time.Since(startPipeline).Seconds())
	connAllowed = result.Action == "allow" || result.Action == "flag"
	_ = connStart

	metrics.ConnectionsTotal.WithLabelValues(result.Action).Inc()
	metrics.RiskScore.Observe(float64(result.Score))
	if result.Bypassed {
		metrics.BypassTotal.WithLabelValues(result.BypassReason).Inc()
	}

	if s.Log != nil {
		s.Log.WithFields(logrus.Fields{
			"client_ip":   connCtx.ClientIP,
			"ja4":         connCtx.JA4,
			"ja4x":        connCtx.JA4X,
			"action":      result.Action,
			"score":       result.Score,
			"sni":         connCtx.SNI,
			"alpn":        connCtx.ALPN,
			"country":     connCtx.Country,
			"tls_version": connCtx.TLSVersion,
			"ja4t":        connCtx.TCPJA4T,
			"dial":        result.Dial,
			"signals":     result.Signals,
			"reason":      result.BypassReason,
			"dst_ip":      cfg.Proxy.BackendHost,
			"src_port":    connCtx.ClientPort,
		}).Info("proxy: connection decision")
	}
	// Phase 875c: a Deferred result is the pre-scoring stub — publish it as
	// provisional; the worker's OnScored hook emits the final event with the
	// real score. Everything else (cache hits, sync hard blocks, allow
	// fast-paths) is already a verdict.
	phase := EventPhaseFinal
	if result.Deferred {
		phase = EventPhaseProvisional
	}
	s.EmitConnectionEvent(connCtx, result, cfg.Proxy.BackendHost, phase)

	switch result.Action {
	case "allow", "flag", "rate_limit":
		s.Forward(clientConn, initialData, connCtx.ClientIP, connCtx.ClientPort)
	case "tarpit":
		// Release AcceptSem before holding the socket in Tarpit so tarpitted
		// bots can never starve legitimate traffic (Phase 880a, [MEM-01]).
		if releaseAccept != nil {
			releaseAccept()
		}
		s.Tarpit(clientConn, initialData, connCtx.ClientIP)
	case "block", "ban":
		if tcpConn, ok := clientConn.(*net.TCPConn); ok {
			_ = tcpConn.SetLinger(0)
		}
	}
}

func (s *Server) Drain(timeoutSeconds int) {
	s.draining.Store(true)
	deadline := time.Now().Add(time.Duration(timeoutSeconds) * time.Second)
	for time.Now().Before(deadline) {
		if atomic.LoadInt64(&s.ActiveConns) <= 0 && atomic.LoadInt64(&s.activeConns) <= 0 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	remaining := atomic.LoadInt64(&s.ActiveConns) + atomic.LoadInt64(&s.activeConns)
	if remaining > 0 && s.Log != nil {
		s.Log.WithField("remaining", remaining).Warn("drain timeout expired; forcing shutdown")
	}
}

func (s *Server) Reload() error {
	// Phase 875c (PHASE_875.md :281-284): serialise reloads and compile /
	// validate everything BEFORE mutating s.Pipeline or s.Cfg — a failed
	// reload must leave the live configuration completely untouched.
	s.reloadMu.Lock()
	defer s.reloadMu.Unlock()

	cfgPath := s.CfgPath
	if cfgPath == "" {
		cfgPath = "config/proxy.yml"
	}
	newCfg, err := config.Load(cfgPath)
	if err != nil {
		metrics.ConfigReloadFailuresTotal.Inc()
		return err
	}
	if err := newCfg.Validate(); err != nil {
		metrics.ConfigReloadFailuresTotal.Inc()
		return fmt.Errorf("config validation failed: %w", err)
	}
	// config.Load already validated the TLS enforcer YAML (phase-875a);
	// compile the connection policy here so a bad policy aborts the reload
	// before any mutation (ReplaceConfig's keep-old-engine path remains as a
	// defensive second layer).
	if _, err := security.CompilePolicy(&newCfg.ConnectionPolicy); err != nil {
		metrics.ConfigReloadFailuresTotal.Inc()
		return fmt.Errorf("connection policy compile failed: %w", err)
	}

	// GeoIP: open the replacement reader before touching live state.
	var newGeo *geoip2.Reader
	if newCfg.GeoIP.DBPath != "" {
		reader, openErr := OpenGeoIPDatabase(newCfg.GeoIP.DBPath, s.Log)
		if openErr == nil {
			newGeo = reader
		} else if cerr := checkGeoIPForCountryRules(newCfg, nil); cerr != nil {
			// Fail-CLOSED: country rules without a GeoIP DB would silently
			// stop matching — abort the reload, keep the old config.
			metrics.ConfigReloadFailuresTotal.Inc()
			return fmt.Errorf("geoip open failed: %w (%v)", openErr, cerr)
		} else if s.Log != nil {
			// Fail-open: keep the previous reader rather than dropping
			// country lookups on a transient file error.
			s.Log.WithError(openErr).Warn("proxy: GeoIP reload failed; keeping previous reader")
		}
	}
	if cerr := checkGeoIPForCountryRules(newCfg, newGeo); cerr != nil {
		metrics.ConfigReloadFailuresTotal.Inc()
		return cerr
	}

	pipelineCfg := BuildPipelineConfig(newCfg)
	if s.Redis != nil && s.Redis.GetString(context.Background(), "attack_mode:escalate") == "1" {
		pipelineCfg.AutoEscalate.Enabled = true
	}
	if s.Redis != nil {
		if raw := s.Redis.GetString(context.Background(), "config:datacenter_policy"); raw != "" {
			var override config.DatacenterPolicyConfig
			if err := json.Unmarshal([]byte(raw), &override); err == nil {
				pipelineCfg.DatacenterPolicy = override
			}
		}
	}

	// GeoIP swap under geoIPMu.Lock, BEFORE ReplaceConfig, so the new
	// policy's country rules never evaluate against the old DB. Close the
	// old reader only after the swap — no LookupCountry can still hold it
	// (readers take RLock and read the pointer inside the lock). A swap
	// invalidates cached country-dependent verdicts: Clear() bumps the
	// epoch, fencing stale workChan writes (PHASE_875.md :284).
	s.geoIPMu.Lock()
	oldGeo := s.GeoIP
	swapped := false
	if newGeo != nil || newCfg.GeoIP.DBPath == "" {
		s.GeoIP = newGeo
		s.geoIP = newGeo
		swapped = oldGeo != newGeo
	}
	s.geoIPMu.Unlock()
	if swapped {
		if oldGeo != nil {
			_ = oldGeo.Close()
		}
		s.Pipeline.ClearDecisionCache()
	}

	s.Pipeline.ReplaceConfig(pipelineCfg)
	s.Mu.Lock()
	s.Cfg = newCfg
	s.cfg = newCfg
	s.StreamHMACSecret = newCfg.Webhooks.StreamHMACSecret
	s.streamHMACSecret = newCfg.Webhooks.StreamHMACSecret
	s.Mu.Unlock()
	if s.PubSub != nil {
		s.PubSub.SetHMACSecret(newCfg.Redis.PubSubHMACSecret)
	}
	LoadSecurityListsWithConfig(context.Background(), s.Redis, s.Pipeline, newCfg)
	metrics.ConfigReloadsTotal.Inc()
	UpdateTLSCertExpiryGauge(os.Getenv("JA4PROXY_TLS_CERT_FILE"), s.Log)
	s.ReloadTrustedCIDRs(context.Background(), newCfg)
	if s.Log != nil {
		s.Log.Info("config reloaded")
	}
	return nil
}

func (s *Server) ReloadTrustedCIDRs(ctx context.Context, cfg *config.Config) {
	if cfg == nil || !cfg.UpstreamTrustEnabled() {
		s.SetTrustedCIDRs(nil)
		if s.Log != nil {
			s.Log.Debug("upstream_trust: disabled; trusted CIDRs cleared")
		}
		return
	}
	baseCIDRs := config.BuildTrustedCIDRs(cfg)
	sources := cfg.TrustedUpstreamSources
	if !sources.NetBox.Enabled {
		s.SetTrustedCIDRs(baseCIDRs)
		if s.Log != nil {
			s.Log.Debug("netbox: disabled; using static CIDRs only")
		}
		return
	}

	netboxCIDRs, err := config.LoadTrustedCIDRsFromNetBox(ctx, sources.NetBox.URL, sources.NetBox.Token, sources.NetBox.Tag)
	if err != nil {
		if s.Log != nil {
			s.Log.WithError(err).Warn("netbox: LoadTrustedCIDRsFromNetBox returned error")
		}
		metrics.NetBoxCIDRsLoaded.WithLabelValues("error").Inc()
		s.SetTrustedCIDRs(baseCIDRs)
		return
	}

	if len(netboxCIDRs) == 0 {
		if s.Log != nil {
			s.Log.Warn("netbox: returned zero CIDRs; using static CIDRs only")
		}
		metrics.NetBoxCIDRsLoaded.WithLabelValues("error").Inc()
		s.SetTrustedCIDRs(baseCIDRs)
		return
	}

	merged := DedupStrings(append(baseCIDRs, netboxCIDRs...))
	s.SetTrustedCIDRs(merged)
	metrics.NetBoxCIDRsLoaded.WithLabelValues("ok").Inc()

	if s.Log != nil {
		s.Log.WithFields(logrus.Fields{
			"static": len(baseCIDRs),
			"netbox": len(netboxCIDRs),
			"total":  len(merged),
		}).Info("netbox: trusted CIDRs reloaded successfully")
	}
}

func (s *Server) SetTrustedCIDRs(cidrs []string) {
	s.TrustedCIDRsMu.Lock()
	defer s.TrustedCIDRsMu.Unlock()
	s.TrustedCIDRs = cidrs
	s.trustedCIDRs = cidrs
}

func (s *Server) GetTrustedCIDRs() []string {
	s.TrustedCIDRsMu.RLock()
	defer s.TrustedCIDRsMu.RUnlock()
	out := make([]string, len(s.TrustedCIDRs))
	copy(out, s.TrustedCIDRs)
	return out
}

// policyUsesCountry reports whether any enabled, enforced connection-policy
// rule references country or country_known (phase-875c). Shadow rules and a
// shadow-mode policy are counterfactual only and never need GeoIP.
func policyUsesCountry(cp *config.ConnectionPolicyConfig) bool {
	if cp == nil || (cp.Enabled != nil && !*cp.Enabled) || cp.Mode == "shadow" {
		return false
	}
	for i := range cp.Rules {
		r := &cp.Rules[i]
		if r.Enabled != nil && !*r.Enabled {
			continue
		}
		if r.Mode == "shadow" {
			continue
		}
		if policyMatchUsesCountry(&r.Match) {
			return true
		}
	}
	return false
}

// policyMatchUsesCountry walks the predicate AST (all/any/not combinators)
// looking for country / country_known references.
func policyMatchUsesCountry(m *config.PolicyMatchYAML) bool {
	if m == nil {
		return false
	}
	if len(m.Country) > 0 || m.CountryKnown != nil {
		return true
	}
	for i := range m.All {
		if policyMatchUsesCountry(&m.All[i]) {
			return true
		}
	}
	for i := range m.Any {
		if policyMatchUsesCountry(&m.Any[i]) {
			return true
		}
	}
	return policyMatchUsesCountry(m.Not)
}

// checkGeoIPForCountryRules enforces require_geoip_for_country_rules
// (phase-875c, PHASE_875.md :279): an enabled enforced rule referencing
// country/country_known aborts cold start or reload when the GeoIP DB is
// unavailable. Fail-CLOSED deliberately — silently skipping country rules
// would let exactly the traffic they target through. Operators must point
// geoip.db_path at a valid .mmdb mounted in docker-compose.prod.yml before
// enabling country rules.
func checkGeoIPForCountryRules(cfg *config.Config, reader *geoip2.Reader) error {
	if reader != nil || cfg == nil {
		return nil
	}
	cp := &cfg.ConnectionPolicy
	if cp.RequireGeoIPForCountryRules != nil && !*cp.RequireGeoIPForCountryRules {
		return nil
	}
	if !policyUsesCountry(cp) {
		return nil
	}
	return fmt.Errorf("connection_policy: an enabled enforced rule references country/country_known but the GeoIP DB is unavailable and require_geoip_for_country_rules is true — point geoip.db_path at a valid .mmdb (mounted in docker-compose.prod.yml) or disable the rule")
}
