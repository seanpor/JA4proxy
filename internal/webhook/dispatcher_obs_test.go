package webhook

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

func TestWebhookDispatcher_SurvivesRedisNilAndMatchesBodyHMAC(t *testing.T) {
	t.Setenv("JA4PROXY_TEST_ALLOW_LOOPBACK", "true")
	mr := miniredis.RunT(t)
	rc := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rc.Close()

	var matched atomic.Bool
	gotBody := make(chan []byte, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		sig := r.Header.Get("X-JA4Proxy-Signature")
		mac := hmac.New(sha256.New, []byte("wh-secret"))
		mac.Write(body)
		want := "sha256=" + hex.EncodeToString(mac.Sum(nil))
		if sig == want {
			matched.Store(true)
		}
		gotBody <- body
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	d, err := NewDispatcher(DispatcherConfig{
		StreamKey: "events:webhook",
		Endpoints: []WebhookEndpoint{{
			ID:             "ep1",
			URL:            srv.URL,
			Secret:         "wh-secret",
			Events:         []string{"block"},
			RetryAttempts:  1,
			TimeoutSeconds: 2,
		}},
	}, rc, nil)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go d.Run(ctx)

	// Wait past the 200ms idle redis.Nil poll so we prove Run() does NOT exit!
	time.Sleep(400 * time.Millisecond)

	rc.XAdd(ctx, &redis.XAddArgs{
		Stream: "events:webhook",
		Values: map[string]any{
			"event": `{"@timestamp":"2027-01-02T00:00:00Z","event.action":"block","source.ip":"203.0.113.5"}`,
		},
	})

	select {
	case <-gotBody:
		if !matched.Load() {
			t.Fatal("X-JA4Proxy-Signature did not match HMAC-SHA256 of exact HTTP body bytes")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Dispatcher.Run exited on idle redis.Nil and never delivered subsequent event")
	}
}
