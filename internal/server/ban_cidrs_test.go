package server

import (
	"context"
	"encoding/json"
	"net"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/sirupsen/logrus"

	redisclient "github.com/seanpor/ja4proxy/internal/redis"
	"github.com/seanpor/ja4proxy/internal/security"
)

func TestLoadSecurityLists_LoadsActiveBanCIDRsAndSkipsExpired(t *testing.T) {
	mr := miniredis.RunT(t)
	rc := redisclient.New(redisclient.Config{Host: mr.Host(), Port: 0}, logrus.New())
	// Re-init with exact port.
	_ = rc.Close()
	host, portStr, _ := net.SplitHostPort(mr.Addr())
	var port int
	for _, ch := range portStr {
		port = port*10 + int(ch-'0')
	}
	rc = redisclient.New(redisclient.Config{Host: host, Port: port}, logrus.New())
	defer rc.Close()

	activeMeta, _ := json.Marshal(map[string]any{
		"expires_at": float64(time.Now().Add(time.Hour).Unix()),
		"reason":     "hostile subnet",
	})
	expiredMeta, _ := json.Marshal(map[string]any{
		"expires_at": float64(time.Now().Add(-time.Hour).Unix()),
		"reason":     "expired subnet",
	})
	mr.HSet("ja4proxy:ban_cidrs", "2001:db8:abcd::/64", string(activeMeta))
	mr.HSet("ja4proxy:ban_cidrs", "198.51.100.0/24", string(expiredMeta))

	p := security.NewPipeline(&security.PipelineConfig{}, rc, logrus.New())
	LoadSecurityListsWithConfig(context.Background(), rc, p, nil)

	resActive := p.Process(context.Background(), &security.ConnectionContext{
		ClientIP: "2001:db8:abcd::42",
		ParsedIP: net.ParseIP("2001:db8:abcd::42"),
	})
	if resActive.Action != "block" && resActive.Action != "ban" {
		t.Fatalf("expected active banned IPv6 /64 CIDR to block/ban, got action=%q reason=%q", resActive.Action, resActive.BypassReason)
	}
	resExpired := p.Process(context.Background(), &security.ConnectionContext{
		ClientIP: "198.51.100.7",
		ParsedIP: net.ParseIP("198.51.100.7"),
	})
	if resExpired.BypassReason == "geoip_cidr_block" || resExpired.Action == "ban" {
		t.Fatalf("expected expired ban CIDR to be skipped, got action=%q reason=%q", resExpired.Action, resExpired.BypassReason)
	}
}
