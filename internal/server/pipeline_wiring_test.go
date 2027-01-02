package server

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"reflect"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/sirupsen/logrus"

	"github.com/seanpor/ja4proxy/internal/config"
	"github.com/seanpor/ja4proxy/internal/health"
	redisclient "github.com/seanpor/ja4proxy/internal/redis"
	"github.com/seanpor/ja4proxy/internal/security"
)

// populateAllConfigFields recursively fills exported fields of v with non-zero
// values so TestBuildPipelineConfig_ZeroDroppedFields can detect any field on
// security.PipelineConfig that BuildPipelineConfig fails to map.
func populateAllConfigFields(v reflect.Value, depth int) {
	if depth > 6 {
		return
	}
	switch v.Kind() {
	case reflect.Pointer:
		if v.IsNil() {
			v.Set(reflect.New(v.Type().Elem()))
		}
		populateAllConfigFields(v.Elem(), depth+1)
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			f := v.Field(i)
			if !f.CanSet() {
				continue
			}
			// Keep nested pointer-to-struct or slice-of-struct bounded.
			if f.Type() == reflect.TypeOf(config.FlexInt(0)) {
				f.SetInt(7)
				continue
			}
			populateAllConfigFields(f, depth+1)
		}
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		v.SetInt(7)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		v.SetUint(7)
	case reflect.Float32, reflect.Float64:
		v.SetFloat(0.75)
	case reflect.String:
		v.SetString("198.51.100.1")
	case reflect.Slice:
		elem := reflect.New(v.Type().Elem()).Elem()
		populateAllConfigFields(elem, depth+1)
		s := reflect.MakeSlice(v.Type(), 1, 1)
		s.Index(0).Set(elem)
		v.Set(s)
	case reflect.Map:
		m := reflect.MakeMap(v.Type())
		k := reflect.New(v.Type().Key()).Elem()
		val := reflect.New(v.Type().Elem()).Elem()
		populateAllConfigFields(k, depth+1)
		populateAllConfigFields(val, depth+1)
		m.SetMapIndex(k, val)
		v.Set(m)
	}
}

// TestBuildPipelineConfig_ZeroDroppedFields fails if any exported field of
// security.PipelineConfig stays at its Go zero value when every field of
// config.Config is populated (Phase 878a, [SEC-01], [TEST-01]).
func TestBuildPipelineConfig_ZeroDroppedFields(t *testing.T) {
	var cfg config.Config
	populateAllConfigFields(reflect.ValueOf(&cfg).Elem(), 0)
	// TLSEnforcerDisabled is inverted from *cfg.TLSEnforcer.Enabled; test both
	// polarity below while keeping all remaining fields non-zero here.
	disabled := false
	cfg.TLSEnforcer.Enabled = &disabled

	pc := BuildPipelineConfig(&cfg)
	if pc == nil {
		t.Fatal("BuildPipelineConfig returned nil")
	}

	// Intentionally zero/special fields documented explicitly.
	intentionallyZero := map[string]string{}

	rv := reflect.ValueOf(*pc)
	rt := rv.Type()
	for i := 0; i < rv.NumField(); i++ {
		f := rt.Field(i)
		if !f.IsExported() {
			continue
		}
		if _, skip := intentionallyZero[f.Name]; skip {
			continue
		}
		if rv.Field(i).IsZero() {
			t.Errorf("PipelineConfig.%s is zero after BuildPipelineConfig (dropped wiring!)", f.Name)
		}
	}

	// Verify inverted TLSEnforcerDisabled=false when Enabled=true.
	enabled := true
	cfg.TLSEnforcer.Enabled = &enabled
	pc2 := BuildPipelineConfig(&cfg)
	if pc2.TLSEnforcerDisabled {
		t.Error("PipelineConfig.TLSEnforcerDisabled should be false when cfg.TLSEnforcer.Enabled is true")
	}
}

// makeMinimalTLS13ClientHelloWithSessionID builds a valid TLS 1.3 ClientHello
// with a 32-byte legacy session_id so SessionResumed is true.
func makeMinimalTLS13ClientHelloWithSessionID() []byte {
	var body bytes.Buffer
	// legacy_version TLS 1.2
	body.Write([]byte{0x03, 0x03})
	// random (32 bytes)
	body.Write(bytes.Repeat([]byte{0xaa}, 32))
	// session_id (32 bytes)
	body.WriteByte(32)
	body.Write(bytes.Repeat([]byte{0xbb}, 32))
	// cipher suites: TLS_AES_128_GCM_SHA256
	body.Write([]byte{0x00, 0x02, 0x13, 0x01})
	// compression: null
	body.Write([]byte{0x01, 0x00})

	var exts bytes.Buffer
	// SNI: example.com
	sni := "example.com"
	exts.Write([]byte{0x00, 0x00})
	_ = binary.Write(&exts, binary.BigEndian, uint16(len(sni)+5))
	_ = binary.Write(&exts, binary.BigEndian, uint16(len(sni)+3))
	exts.WriteByte(0x00)
	_ = binary.Write(&exts, binary.BigEndian, uint16(len(sni)))
	exts.WriteString(sni)
	// supported_versions: TLS 1.3
	exts.Write([]byte{0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04})

	_ = binary.Write(&body, binary.BigEndian, uint16(exts.Len()))
	body.Write(exts.Bytes())

	var hs bytes.Buffer
	hs.WriteByte(0x01)
	bLen := body.Len()
	hs.Write([]byte{byte(bLen >> 16), byte(bLen >> 8), byte(bLen)})
	hs.Write(body.Bytes())

	var rec bytes.Buffer
	rec.Write([]byte{0x16, 0x03, 0x01})
	_ = binary.Write(&rec, binary.BigEndian, uint16(hs.Len()))
	rec.Write(hs.Bytes())
	return rec.Bytes()
}

type fakeAddrConn struct {
	net.Conn
	remote *net.TCPAddr
}

func (c *fakeAddrConn) RemoteAddr() net.Addr { return c.remote }

// TestHandleConn_CallsTCPAnalyzerLifecycle verifies HandleConn writes
// concurrent:<ip> (incremented open, decremented/cleaned on close), session:<ip>,
// and return_visitor:<ip> in Redis (Phase 878a).
func TestHandleConn_CallsTCPAnalyzerLifecycle(t *testing.T) {
	mr, err := miniredis.Run()
	if err != nil {
		t.Fatalf("miniredis: %v", err)
	}
	defer mr.Close()

	log := logrus.New()
	log.SetOutput(&bytes.Buffer{})
	cfg := config.DefaultConfig()
	cfg.Proxy.ProxyProtocol = false
	cfg.Proxy.ReadTimeout = 2
	cfg.Proxy.ConnectionTimeout = 1
	cfg.Proxy.BackendHost = "127.0.0.1"
	cfg.Proxy.BackendPort = 1 // unused / immediate close
	cfg.TCPAnalyzer.Enabled = true
	cfg.TCPAnalyzer.SessionResumptionEnabled = true
	cfg.TCPAnalyzer.ReturnVisitorEnabled = true
	cfg.TCPAnalyzer.ConcurrencyEnabled = true

	var host string
	var port int
	host, portStr, _ := net.SplitHostPort(mr.Addr())
	fmt.Sscanf(portStr, "%d", &port)
	rc := redisclient.New(redisclient.Config{
		Host:    host,
		Port:    port,
		Timeout: time.Second,
	}, log)
	defer rc.Close()

	p := security.NewPipeline(BuildPipelineConfig(cfg), rc, log)
	p.Sync = true

	srv := &Server{
		Cfg:         cfg,
		Log:         log,
		Pipeline:    p,
		Redis:       rc,
		HealthState: health.New(health.Config{FailThreshold: 3}),
		AcceptSem:   make(chan struct{}, 16),
		TarpitPerIP: make(map[string]int),
	}

	clientSide, serverSide := net.Pipe()
	wrapped := &fakeAddrConn{
		Conn:   serverSide,
		remote: &net.TCPAddr{IP: net.ParseIP("198.51.100.42"), Port: 54321},
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.HandleConn(context.Background(), wrapped)
	}()

	_, _ = clientSide.Write(makeMinimalTLS13ClientHelloWithSessionID())
	_ = clientSide.Close()

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("HandleConn timed out")
	}

	// concurrent:<ip> must be cleaned back to 0 / absent on defer close.
	if val, err := mr.Get("concurrent:198.51.100.42"); err == nil && val != "0" {
		t.Errorf("concurrent counter leaked after HandleConn return: got %q, want 0 or deleted", val)
	}
	// session:<ip> must record total=1 and resumed=1.
	if got := mr.HGet("session:198.51.100.42", "total"); got != "1" {
		t.Errorf("session:198.51.100.42 total = %q, want 1", got)
	}
	if got := mr.HGet("session:198.51.100.42", "resumed"); got != "1" {
		t.Errorf("session:198.51.100.42 resumed = %q, want 1", got)
	}
	// return_visitor:<ip> must record total=1 and first_seen.
	if got := mr.HGet("return_visitor:198.51.100.42", "total"); got != "1" {
		t.Errorf("return_visitor:198.51.100.42 total = %q, want 1", got)
	}
	if got := mr.HGet("return_visitor:198.51.100.42", "first_seen"); got == "" {
		t.Error("return_visitor:198.51.100.42 first_seen was not recorded")
	}
}
