package security

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/sirupsen/logrus"
)

// TestRDAPEnricher_CachesResultInRedis verifies enrich() caches rdap:ip:<ip> in
// Redis so repeated lookups do not hammer the RDAP API (Phase 879c, [STATE-05]).
func TestRDAPEnricher_CachesResultInRedis(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"name":"EVIL-HOSTING","handle":"EVIL-1"}`))
	}))
	defer srv.Close()

	mr := &mockRedis{data: make(map[string]string)}
	rdap := NewRDAPEnricher(&RDAPConfig{
		Enabled:               true,
		MinTriggerScore:       20,
		KnownBadOrgScore:      45,
		KnownBadOrgs:          []KnownBadOrgEntry{{Handle: "EVIL-1", Name: "EVIL-HOSTING", Score: 45}},
		BlockExpansionEnabled: true,
		RequireKnownBadOrg:    true,
	}, mr, logrus.New())
	rdap.baseURL = srv.URL

	ctx := context.Background()
	conn := &ConnectionContext{ClientIP: "198.51.100.77", ALPN: ""}
	rdap.enrich(ctx, rdapJob{ip: conn.ClientIP, score: 80, alpn: ""})
	if mr.GetString(ctx, "rdap:ip:198.51.100.77") == "" {
		t.Fatal("expected rdap:ip:198.51.100.77 to be cached in Redis")
	}
	// Second GetSignals call must hit cache and not enqueue another lookup.
	sigs := rdap.GetSignals(ctx, conn, 80)
	if len(sigs) == 0 {
		t.Fatalf("expected RDAP signal from cached rdap:ip entry, got none")
	}
	if hits.Load() != 1 {
		t.Fatalf("expected exactly 1 RDAP HTTP request, got %d", hits.Load())
	}
	if mr.GetString(ctx, "ban_cidr:198.51.100.0/24") == "" {
		t.Error("expected block expansion to persist ban_cidr:198.51.100.0/24")
	}
}
