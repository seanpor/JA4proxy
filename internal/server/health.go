package server

import (
	"context"
	"encoding/json"
	"math"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/seanpor/ja4proxy/internal/health"
	"github.com/seanpor/ja4proxy/internal/metrics"
)

func classifyTLSParseError(err error) string {
	if err == nil {
		return "other"
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "truncat") || strings.Contains(msg, "short"):
		return "truncated"
	case strings.Contains(msg, "version"):
		return "bad_version"
	case strings.Contains(msg, "length") || strings.Contains(msg, "record"):
		return "bad_record_len"
	case strings.Contains(msg, "extension"):
		return "malformed_ext"
	default:
		return "other"
	}
}

// HandleLivez is the dependency-free Kubernetes liveness probe (Phase 882b,
// [STATE-06]). It never checks Redis so a Redis blip cannot cascade-restart pods.
func (s *Server) HandleLivez(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"status":"ok"}` + "\n"))
}

// HandleReadyz reports whether this proxy instance can serve TLS traffic.
// Returns 503 when draining or when the configured TLS cert has expired;
// reports Redis degradation in JSON without flapping pod readiness (Phase 882b).
func (s *Server) HandleReadyz(w http.ResponseWriter, r *http.Request) {
	draining := s.draining.Load()
	redisStatus := "ok"
	if s.Redis != nil {
		ctx, cancel := context.WithTimeout(r.Context(), 500*time.Millisecond)
		if err := s.Redis.Ping(ctx); err != nil {
			redisStatus = "degraded"
		}
		cancel()
	}
	status := "ok"
	code := http.StatusOK
	if draining {
		status = "draining"
		code = http.StatusServiceUnavailable
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"status": status,
		"redis":  redisStatus,
	})
}

func (s *Server) HandleHealth(w http.ResponseWriter, r *http.Request) {
	defer func() {
		if rec := recover(); rec != nil {
			metrics.HealthCheckPanicsTotal.Inc()
			if s.Log != nil {
				s.Log.WithField("panic", rec).Error("health check recovered from panic")
			}
			http.Error(w, "internal server error", http.StatusInternalServerError)
		}
	}()
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	redisStatus := "ok"
	if s.Redis != nil {
		if err := s.Redis.Ping(ctx); err != nil {
			redisStatus = "error"
		}
	}
	status := "ok"
	if redisStatus != "ok" {
		status = "degraded"
		w.WriteHeader(http.StatusServiceUnavailable)
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(map[string]string{"status": status, "redis": redisStatus}); err != nil {
		if s.Log != nil {
			s.Log.WithError(err).Warn("health: failed to encode response")
		}
	}
}

// HandleHealthDeep caches Prometheus Gather() (single pass) for 15s and avoids
// full-DB Redis SCAN operations (Phase 882b, [OBS-02]).
func (s *Server) HandleHealthDeep(w http.ResponseWriter, r *http.Request) {
	defer func() {
		if rec := recover(); rec != nil {
			metrics.HealthCheckPanicsTotal.Inc()
			if s.Log != nil {
				s.Log.WithField("panic", rec).Error("health deep recovered from panic")
			}
			http.Error(w, "internal server error", http.StatusInternalServerError)
		}
	}()

	now := time.Now()
	s.healthDeepMu.Lock()
	if len(s.healthDeepCache) > 0 && now.Before(s.healthDeepExpiry) {
		cached := s.healthDeepCache
		s.healthDeepMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(cached)
		return
	}
	s.healthDeepMu.Unlock()

	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()

	s.Mu.Lock()
	if s.HealthState == nil {
		s.HealthState = health.New(health.Config{FailThreshold: 3})
	}
	hs := s.HealthState
	s.Mu.Unlock()

	redisOK := true
	redisLatencyMs := 0.0
	t0 := time.Now()
	if s.Redis != nil {
		if err := s.Redis.Ping(ctx); err != nil {
			redisOK = false
			hs.RecordFailure("redis")
		} else {
			redisLatencyMs = float64(time.Since(t0).Microseconds()) / 1000.0
			hs.RecordSuccess("redis")
		}
	} else {
		redisOK = false
		hs.RecordFailure("redis")
	}
	redisUnhealthy := hs.IsUnhealthy("redis")

	dial := 0
	if s.Pipeline != nil {
		dial = s.Pipeline.GetCachedDial()
	} else if s.Redis != nil {
		dial = s.Redis.GetDial(ctx)
	}

	// Single Prometheus Gather() pass (Phase 882b: eliminates double Gather).
	connTotal := 0.0
	blocksTotal := 0.0
	certTSVal := -1.0
	if mfs, gatherErr := prometheus.DefaultGatherer.Gather(); gatherErr == nil {
		for _, mf := range mfs {
			switch mf.GetName() {
			case "ja4proxy_connections_total":
				for _, m := range mf.GetMetric() {
					val := m.GetCounter().GetValue()
					connTotal += val
					for _, lp := range m.GetLabel() {
						if lp.GetName() == "action" {
							a := lp.GetValue()
							if a == "block" || a == "ban" || a == "tarpit" || a == "rate_limit" {
								blocksTotal += val
							}
						}
					}
				}
			case "ja4proxy_tls_cert_expiry_timestamp_seconds":
				for _, m := range mf.GetMetric() {
					certTSVal = m.GetGauge().GetValue()
				}
			}
		}
	}

	var certDaysRemaining float64
	certExpired := false
	if certTSVal > 0 {
		certDaysRemaining = (certTSVal - float64(now.Unix())) / 86400.0
		if certDaysRemaining <= 0 {
			certDaysRemaining = 0
			certExpired = true
		}
	}

	blockRatePct := 0.0
	if connTotal > 0 {
		blockRatePct = blocksTotal / connTotal * 100.0
	}

	s.Mu.RLock()
	cfgSnap := s.Cfg
	s.Mu.RUnlock()
	tarpitMax := 0
	if cfgSnap != nil {
		tarpitMax = effectiveTarpitCap(cfgSnap)
	}
	s.TarpitMu.Lock()
	tarpitActive := s.TarpitConcurrent
	s.TarpitMu.Unlock()
	tarpitStatus := "ok"
	if tarpitMax > 0 && tarpitActive >= tarpitMax {
		tarpitStatus = "degraded"
	}

	s.geoIPMu.RLock()
	geoIPPresent := s.GeoIP != nil
	s.geoIPMu.RUnlock()
	geoIPStatus := "ok"
	if !geoIPPresent {
		geoIPStatus = "missing"
	}

	status := "ok"
	if redisUnhealthy || certExpired {
		status = "error"
	} else if !redisOK || redisLatencyMs > 50 || tarpitStatus == "degraded" {
		status = "degraded"
	}

	activeBans := 0
	if s.Pipeline != nil {
		activeBans = s.Pipeline.LocalBanCount()
	}

	resp := map[string]any{
		"status":             status,
		"redis_connected":    redisOK,
		"redis_latency_ms":   math.Round(redisLatencyMs*100) / 100,
		"dial":               dial,
		"active_connections": atomic.LoadInt64(&s.ActiveConns),
		"connections_total":  int(connTotal),
		"block_rate_pct":     math.Round(blockRatePct*100) / 100,
		"active_bans":        activeBans,
		"tarpit": map[string]any{
			"active": tarpitActive,
			"max":    tarpitMax,
			"status": tarpitStatus,
		},
		"geoip": map[string]any{
			"present": geoIPPresent,
			"status":  geoIPStatus,
		},
	}
	if certTSVal > 0 {
		resp["cert_days_remaining"] = math.Round(certDaysRemaining*10) / 10
	} else {
		resp["cert_days_remaining"] = nil
	}
	payload, err := json.Marshal(resp)
	if err != nil {
		if s.Log != nil {
			s.Log.WithError(err).Warn("health/deep: failed to encode response")
		}
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	payload = append(payload, '\n')

	if status == "ok" {
		s.healthDeepMu.Lock()
		s.healthDeepCache = payload
		s.healthDeepExpiry = now.Add(15 * time.Second)
		s.healthDeepMu.Unlock()
	}

	w.Header().Set("Content-Type", "application/json")
	if redisUnhealthy || certExpired {
		w.WriteHeader(http.StatusServiceUnavailable)
	}
	_, _ = w.Write(payload)
}

func (s *Server) HandleMetricsSummary(w http.ResponseWriter, r *http.Request) {
	s.HandleHealthDeep(w, r)
}
