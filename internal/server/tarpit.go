package server

import (
	"context"
	"fmt"
	"net"
	"time"

	"github.com/sirupsen/logrus"

	"github.com/seanpor/ja4proxy/internal/config"
	"github.com/seanpor/ja4proxy/internal/metrics"
)

// effectiveTarpitCap isolates tarpit concurrency to at most 20% of
// MaxConnections so tarpitted bots can never starve AcceptSem (Phase 880a, [MEM-01]).
func effectiveTarpitCap(cfg *config.Config) int {
	acceptCap := 1000
	maxTarpit := 500
	if cfg != nil {
		if cfg.Proxy.MaxConnections > 0 {
			acceptCap = cfg.Proxy.MaxConnections
		}
		if cfg.Tarpit.MaxActiveConnections > 0 {
			maxTarpit = cfg.Tarpit.MaxActiveConnections
		}
	}
	budget := acceptCap / 5
	if budget < 1 {
		budget = 1
	}
	if maxTarpit > budget {
		return budget
	}
	if maxTarpit < 1 {
		return 1
	}
	return maxTarpit
}

func (s *Server) Tarpit(clientConn net.Conn, data []byte, clientIP string) {
	s.Mu.RLock()
	cfg := s.Cfg
	s.Mu.RUnlock()

	maxConcurrent := effectiveTarpitCap(cfg)
	maxPerIP := cfg.Tarpit.MaxPerIP
	if maxPerIP <= 0 {
		maxPerIP = 3
	}
	overflowAction := cfg.Tarpit.OverflowAction
	if overflowAction == "" {
		overflowAction = "block"
	}

	if s.TarpitSem != nil {
		select {
		case s.TarpitSem <- struct{}{}:
			defer func() { <-s.TarpitSem }()
		default:
			metrics.TarpitOverflowDroppedTotal.Inc()
			metrics.TarpitOverflowTotal.WithLabelValues(overflowAction).Inc()
			if overflowAction == "allow" {
				if rel, ok := s.TryAcquireAccept(); ok {
					defer rel()
					s.Forward(clientConn, data, clientIP, RemotePort(clientConn))
				} else if tcpConn, ok := clientConn.(*net.TCPConn); ok {
					_ = tcpConn.SetLinger(0)
				}
			} else if tcpConn, ok := clientConn.(*net.TCPConn); ok {
				_ = tcpConn.SetLinger(0)
			}
			return
		}
	}

	acquired := false
	s.TarpitMu.Lock()
	if s.TarpitPerIP == nil {
		s.TarpitPerIP = make(map[string]int)
	}
	overGlobal := s.TarpitConcurrent >= maxConcurrent
	overPerIP := s.TarpitPerIP[clientIP] >= maxPerIP
	if !overGlobal && !overPerIP {
		s.TarpitConcurrent++
		s.TarpitPerIP[clientIP]++
		metrics.TarpitConcurrent.Set(float64(s.TarpitConcurrent))
		acquired = true
	}
	s.TarpitMu.Unlock()

	if !acquired {
		metrics.TarpitOverflowDroppedTotal.Inc()
		metrics.TarpitOverflowTotal.WithLabelValues(overflowAction).Inc()
		s.Log.WithFields(logrus.Fields{
			"ip":     clientIP,
			"action": overflowAction,
		}).Info("tarpit: capacity reached — executing overflow action")

		if overflowAction == "allow" {
			if rel, ok := s.TryAcquireAccept(); ok {
				defer rel()
				s.Forward(clientConn, data, clientIP, RemotePort(clientConn))
			} else if tcpConn, ok := clientConn.(*net.TCPConn); ok {
				_ = tcpConn.SetLinger(0)
			}
		} else if tcpConn, ok := clientConn.(*net.TCPConn); ok {
			_ = tcpConn.SetLinger(0)
		}
		return
	}

	defer func() {
		s.TarpitMu.Lock()
		s.TarpitConcurrent--
		if s.TarpitConcurrent < 0 {
			s.TarpitConcurrent = 0
		}
		ipCount := s.TarpitPerIP[clientIP]
		if ipCount <= 1 {
			delete(s.TarpitPerIP, clientIP)
		} else {
			s.TarpitPerIP[clientIP] = ipCount - 1
		}
		metrics.TarpitConcurrent.Set(float64(s.TarpitConcurrent))
		s.TarpitMu.Unlock()
	}()

	tarpitAddr := net.JoinHostPort(cfg.Proxy.TarpitHost, fmt.Sprintf("%d", cfg.Proxy.TarpitPort.Int()))
	dialCtx, dialCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer dialCancel()
	tarpitConn, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(dialCtx, "tcp", tarpitAddr)
	if err != nil {
		metrics.TarpitBackendErrorsTotal.Inc()
		s.Log.WithError(err).Debug("proxy: tarpit connect failed; closing connection")
		return
	}
	defer tarpitConn.Close()

	inactivity := time.Duration(cfg.Tarpit.InactivityTimeoutSeconds) * time.Second
	if inactivity <= 0 {
		inactivity = 60 * time.Second
	}
	lifetime := time.Duration(cfg.Tarpit.MaxLifetimeSeconds) * time.Second
	if lifetime <= 0 {
		lifetime = 300 * time.Second // JA4PROXY-2026-0116: hard ceiling
	}
	hardExpiry := time.Now().Add(lifetime)
	// clamp ensures per-iteration inactivity deadlines NEVER extend past the
	// immutable hardExpiry (Phase 880a, [MEM-01]).
	clamp := func(idle time.Duration) (time.Time, bool) {
		now := time.Now()
		if !now.Before(hardExpiry) {
			return time.Time{}, false
		}
		d := now.Add(idle)
		if d.After(hardExpiry) {
			return hardExpiry, true
		}
		return d, true
	}

	if d, ok := clamp(inactivity); ok {
		_ = tarpitConn.SetWriteDeadline(d)
	} else {
		return
	}
	if _, err := tarpitConn.Write(data); err != nil {
		s.Log.WithError(err).Debug("proxy: write to tarpit failed")
		return
	}

	_ = clientConn.SetDeadline(hardExpiry)
	_ = tarpitConn.SetDeadline(hardExpiry)

	done := make(chan struct{}, 2)
	copyOne := func(dst, src net.Conn) {
		defer func() { done <- struct{}{} }()
		buf := make([]byte, 512)
		for {
			rd, ok := clamp(inactivity)
			if !ok {
				return
			}
			_ = src.SetReadDeadline(rd)
			n, err := src.Read(buf)
			if n > 0 {
				wd, wok := clamp(inactivity)
				if !wok {
					return
				}
				_ = dst.SetWriteDeadline(wd)
				if _, werr := dst.Write(buf[:n]); werr != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}
	go copyOne(tarpitConn, clientConn)
	go copyOne(clientConn, tarpitConn)

	<-done
	_ = clientConn.Close()
	_ = tarpitConn.Close()
	<-done
}
