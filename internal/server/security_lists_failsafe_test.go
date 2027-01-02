package server

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	dto "github.com/prometheus/client_model/go"
	"github.com/sirupsen/logrus"

	"github.com/seanpor/ja4proxy/internal/config"
	"github.com/seanpor/ja4proxy/internal/metrics"
	redisclient "github.com/seanpor/ja4proxy/internal/redis"
	"github.com/seanpor/ja4proxy/internal/security"
)

// TestLoadSecurityLists_PreservesLastKnownGoodOnRedisError ensures a transient
// Redis failure during reload never wipes in-memory JA4 sets and always retains
// static proxy.yml lists (Phase 879c, [STATE-04]).
func TestLoadSecurityLists_PreservesLastKnownGoodOnRedisError(t *testing.T) {
	mr, err := miniredis.Run()
	if err != nil {
		t.Fatal(err)
	}
	host, portStr, _ := net.SplitHostPort(mr.Addr())
	var port int
	for i := 0; i < len(portStr); i++ {
		port = port*10 + int(portStr[i]-'0')
	}

	log := logrus.New()
	log.SetOutput(&bytes.Buffer{})
	rc := redisclient.New(redisclient.Config{Host: host, Port: port, Timeout: time.Second}, log)
	defer rc.Close()

	cfg := config.DefaultConfig()
	cfg.Security.Whitelist = []string{"static_wl_ja4"}
	cfg.Security.Blacklist = []string{"static_bl_ja4"}

	p := security.NewPipeline(BuildPipelineConfig(cfg), rc, log)
	mr.SAdd("ja4:blacklist", "redis_bl_ja4")
	mr.SAdd("ja4:whitelist", "redis_wl_ja4")

	LoadSecurityListsWithConfig(context.Background(), rc, p, cfg)
	if !p.Blacklist["redis_bl_ja4"] || !p.Blacklist["static_bl_ja4"] {
		t.Fatalf("expected both redis and static blacklist entries after initial load, got %+v", p.Blacklist)
	}

	// Simulate Redis outage.
	mr.Close()

	var mBefore dto.Metric
	_ = metrics.SecurityListReloadErrorsTotal.Write(&mBefore)
	before := mBefore.GetCounter().GetValue()

	LoadSecurityListsWithConfig(context.Background(), rc, p, cfg)

	if !p.Blacklist["redis_bl_ja4"] || !p.Blacklist["static_bl_ja4"] {
		t.Fatalf("Redis outage wiped live blacklist: %+v", p.Blacklist)
	}
	if !p.Whitelist["redis_wl_ja4"] || !p.Whitelist["static_wl_ja4"] {
		t.Fatalf("Redis outage wiped live whitelist: %+v", p.Whitelist)
	}
	var mAfter dto.Metric
	_ = metrics.SecurityListReloadErrorsTotal.Write(&mAfter)
	if mAfter.GetCounter().GetValue() <= before {
		t.Fatalf("SecurityListReloadErrorsTotal did not increment: before=%v after=%v", before, mAfter.GetCounter().GetValue())
	}
}
