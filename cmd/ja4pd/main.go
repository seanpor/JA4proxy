// Copyright (c) 2026 JA4proxy Authors. All rights reserved.
// Use of this source code is governed by an MIT-style
// license that can be found in the LICENSE file.

// JA4proxy — Go TLS-aware passthrough security proxy binary daemon.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/sirupsen/logrus"

	"github.com/seanpor/ja4proxy/internal/config"
	"github.com/seanpor/ja4proxy/internal/metrics"
	"github.com/seanpor/ja4proxy/internal/server"
)

func RunDaemon(ctx context.Context, cfg *config.Config, cfgPath string, log *logrus.Logger) error {
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("invalid config: %w", err)
	}
	srv, err := server.NewWithConfigPath(cfg, cfgPath, log)
	if err != nil {
		return fmt.Errorf("failed to initialise proxy: %w", err)
	}

	server.UpdateTLSCertExpiryGauge(os.Getenv("JA4PROXY_TLS_CERT_FILE"), log)

	go metrics.StartNTPMonitor(ctx, 60, log)

	srv.Serve(ctx)
	return nil
}

func main() {
	healthCheck := flag.Bool("health-check", false, "Perform HTTP health check against local proxy and exit")
	healthURL := flag.String("health-url", "http://127.0.0.1:9090/health", "Target URL for health check")
	flag.Parse()

	if *healthCheck || (len(os.Args) > 1 && os.Args[1] == "healthcheck") {
		url := *healthURL
		if len(os.Args) > 1 && os.Args[1] == "healthcheck" && len(os.Args) > 2 {
			url = os.Args[2]
		}
		client := &http.Client{Timeout: 3 * time.Second}
		// #nosec G704 -- internal loopback health check probe using validated CLI target
		resp, err := client.Get(url)
		if err != nil {
			fmt.Fprintf(os.Stderr, "health check failed: %v\n", err)
			os.Exit(1)
		}
		defer resp.Body.Close()
		// LimitReader caps loopback health check response to 64 KiB (AGENTS.md / CWE-400 / Phase 866).
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		if resp.StatusCode != http.StatusOK {
			fmt.Fprintf(os.Stderr, "health check status non-200: %d\n", resp.StatusCode)
			if len(body) > 0 {
				fmt.Fprintln(os.Stderr, string(body))
			}
			os.Exit(1)
		}
		if len(body) > 0 {
			fmt.Println(string(body))
		}
		os.Exit(0)
	}

	cfgPath := os.Getenv("CONFIG_PATH")
	if cfgPath == "" {
		cfgPath = "config/proxy.yml"
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to load config: %v\n", err)
		os.Exit(1)
	}
	if err := cfg.Validate(); err != nil {
		fmt.Fprintf(os.Stderr, "invalid config: %v\n", err)
		os.Exit(1)
	}

	log := server.NewLogger(cfg)
	log.WithFields(logrus.Fields{
		"version": config.Version,
		"built":   config.BuildDate,
		"commit":  config.GitCommit,
	}).Info("JA4proxy daemon starting")

	if os.Getenv("ENVIRONMENT") == "production" && os.Getenv("ALLOW_UNAUTH_REDIS") == "true" {
		log.Fatal("Insecure Redis config blocked in production")
	}

	metrics.Register()

	srv, err := server.NewWithConfigPath(cfg, cfgPath, log)
	if err != nil {
		log.WithError(err).Fatal("failed to initialise proxy")
	}

	server.UpdateTLSCertExpiryGauge(os.Getenv("JA4PROXY_TLS_CERT_FILE"), log)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go metrics.StartNTPMonitor(ctx, 60, log)

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)

	go func() {
		for sig := range sigChan {
			switch sig {
			case syscall.SIGHUP:
				log.Info("SIGHUP received — reloading configuration")
				if err := srv.Reload(); err != nil {
					log.WithError(err).Error("failed to reload configuration")
				}
			case syscall.SIGINT, syscall.SIGTERM:
				log.WithField("signal", sig).Info("shutdown signal received")
				cancel()
				srv.Drain(cfg.Proxy.DrainTimeoutSeconds)
				os.Exit(0)
			}
		}
	}()

	srv.Serve(ctx)
}
