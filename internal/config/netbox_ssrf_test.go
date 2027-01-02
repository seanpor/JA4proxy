package config

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestNetBox_RejectsCleartextAndCrossOriginNextURL(t *testing.T) {
	var evilHit atomic.Bool
	evilSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		evilHit.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer evilSrv.Close()

	var nbSrv *httptest.Server
	nbSrv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next := evilSrv.URL + "/steal"
		_ = json.NewEncoder(w).Encode(map[string]any{
			"results": []map[string]string{{"prefix": "203.0.113.0/24"}},
			"next":    next,
		})
	}))
	defer nbSrv.Close()

	// Exercise the validation helper directly against cleartext & cross-origin next URLs.
	if err := validateNetBoxNextURL(nbSrv.URL, evilSrv.URL+"/steal"); err == nil {
		t.Fatal("expected cleartext/cross-origin next URL to be rejected")
	}
	if err := validateNetBoxNextURL(nbSrv.URL, "https://attacker.example/api/ipam/prefixes/?page=2"); err == nil {
		t.Fatal("expected cross-origin https next URL to be rejected")
	}
	if err := validateNetBoxNextURL(nbSrv.URL, nbSrv.URL+"/api/ipam/prefixes/?offset=1000"); err != nil {
		t.Fatalf("expected same-origin https next URL to pass, got %v", err)
	}
	_ = context.Background()
	if evilHit.Load() {
		t.Fatal("evil server must never be contacted")
	}
}
