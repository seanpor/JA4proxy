package security

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/sirupsen/logrus"
)

func TestAbuseIPDB_Non200DoesNotCacheZeroAndNilRedisSafe(t *testing.T) {
	for _, code := range []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusServiceUnavailable} {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(code)
			_, _ = w.Write([]byte(`{"errors":[{"detail":"err"}]}`))
		}))
		defer srv.Close()

		log := logrus.New()
		log.SetOutput(&bytes.Buffer{})
		a := NewAbuseIPDB(&AbuseIPDBConfig{
			Enabled: true,
			APIKey:  "test-key",
			APIURL:  srv.URL,
		}, nil, log)
		a.http = srv.Client()
		a.lookup(context.Background(), "203.0.113.55")

		if _, hit := a.localCache.Get("203.0.113.55"); hit {
			t.Fatalf("status %d poisoned localCache with score 0", code)
		}
	}
}

func TestFeedDownloader_DetectsTruncationAndBuildRangerRejectsBroadPrefixes(t *testing.T) {
	badFeed := strings.Join([]string{
		"0.0.0.0/0",
		"::/0",
		"10.0.0.0/7",
		"2001:db8::/15",
		"203.0.113.0/24",
	}, "\n")
	ranger, loaded, err := BuildRanger(strings.NewReader(badFeed), "cidr")
	if err != nil {
		t.Fatalf("BuildRanger unexpected error: %v", err)
	}
	if loaded != 1 {
		t.Fatalf("expected only 1 safe prefix (/24) loaded, got %d", loaded)
	}
	_ = ranger

	oversized := strings.Repeat("a", maxFeedBytes+16)
	_, err = readBoundedFeed(strings.NewReader(oversized))
	if err == nil {
		t.Fatal("expected truncation error when feed exceeds maxFeedBytes")
	}
}
