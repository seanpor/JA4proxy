package logging

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/sirupsen/logrus"
)

var (
	inlineIPv4Re    = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	inlineIPv6Re    = regexp.MustCompile(`(?i)[0-9a-f:.]{2,}`)
	inlineSecretRe  = regexp.MustCompile(`(?i)(token|password|secret|key|authorization)=([^\s,;]+)`)
	inlineBearerRe  = regexp.MustCompile(`(?i)\bBearer\s+[^\s,;"]+`)
	inlineJSONSecRe = regexp.MustCompile(`(?i)"(token|password|secret|api_key)"\s*:\s*"[^"]*"`)
	inlineURLCredRe = regexp.MustCompile(`://[^/\s:@]+:[^/\s@]+@`)
)

// SensitiveFieldRedactor is a logrus hook that rewrites sensitive values in
// log fields before they are serialised by the formatter.
//
// Phase 883c ([PRIV-04]): fails closed (Enabled=true) whenever ENVIRONMENT is
// unset or not an explicit dev/test value, inspects error values, redacts
// dst_ip/host/remote_addr, and optionally HMAC-pseudonymizes allowed-traffic
// client_ip/sni fields.
type SensitiveFieldRedactor struct {
	Enabled              bool
	PseudonymizeAllowPII bool
	HMACKey              []byte
}

// NewSensitiveFieldRedactor returns a redactor enabled by default unless
// ENVIRONMENT is explicitly dev/development/test/testing/local/ci.
func NewSensitiveFieldRedactor() *SensitiveFieldRedactor {
	env := strings.ToLower(strings.TrimSpace(os.Getenv("ENVIRONMENT")))
	isDev := env == "dev" || env == "development" || env == "test" || env == "testing" || env == "local" || env == "ci"
	hmacKey := []byte(os.Getenv("LOG_HMAC_KEY"))
	pseudo := strings.EqualFold(os.Getenv("LOG_PSEUDONYMIZE_ALLOW_PII"), "true")
	return &SensitiveFieldRedactor{
		Enabled:              !isDev,
		PseudonymizeAllowPII: pseudo,
		HMACKey:              hmacKey,
	}
}

// Levels implements logrus.Hook — we want every level to be redacted.
func (r *SensitiveFieldRedactor) Levels() []logrus.Level {
	return logrus.AllLevels
}

// pathFields are logrus field names whose values are filesystem paths.
// They are rewritten to just the basename so operators can still correlate
// "which cert failed" without exposing directory layout.
var pathFields = map[string]struct{}{
	"path":        {},
	"cert_path":   {},
	"key_path":    {},
	"ca_path":     {},
	"db_path":     {},
	"config_path": {},
	"feed_path":   {},
	"file":        {},
	"filename":    {},
}

// addrFields are field names whose values are host:port pairs. The host
// portion is replaced with a literal "<redacted>"; the port is preserved
// so operators can still see which listener or upstream is affected.
var addrFields = map[string]struct{}{
	"addr":        {},
	"backend":     {},
	"bind":        {},
	"dst_ip":      {},
	"host":        {},
	"peer":        {},
	"remote":      {},
	"remote_addr": {},
	"target":      {},
	"upstream":    {},
}

// opaqueFields are field names whose entire value is sensitive and has no
// useful residual shape — drop the value altogether.
var opaqueFields = map[string]struct{}{
	"prefix":     {}, // CIDR from netbox — can expose trusted network topology
	"val":        {}, // generic "offending value" context on parse errors
	"pubsub_raw": {}, // JA4PROXY-2026-0074: pubsub message payload may contain HMAC signatures
	"sig":        {}, // JA4PROXY-2026-0075: tampered HMAC signature on dial mismatch log
}

func (r *SensitiveFieldRedactor) pseudonymize(val string) string {
	if val == "" {
		return ""
	}
	if len(r.HMACKey) == 0 {
		return "<redacted-pii>"
	}
	m := hmac.New(sha256.New, r.HMACKey)
	m.Write([]byte(val))
	return "hmac:" + hex.EncodeToString(m.Sum(nil))[:16]
}

func redactErrorText(s string) string {
	s = inlineURLCredRe.ReplaceAllString(s, "://<redacted>@")
	s = inlineBearerRe.ReplaceAllString(s, "Bearer <redacted>")
	s = inlineJSONSecRe.ReplaceAllString(s, `"$1":"<redacted>"`)
	s = inlineSecretRe.ReplaceAllString(s, "$1=<redacted>")
	s = inlineIPv4Re.ReplaceAllString(s, "<redacted-ip>")
	// Replace any valid IPv6 literal (e.g., 2001:db8::1, ::1, ::ffff:...) without
	// mangling HH:MM:SS timestamps or key:value tokens.
	s = inlineIPv6Re.ReplaceAllStringFunc(s, func(tok string) string {
		if !strings.Contains(tok, ":") {
			return tok
		}
		trimmed := strings.TrimRight(tok, ".,;")
		suffix := tok[len(trimmed):]
		if addr, err := netip.ParseAddr(trimmed); err == nil && addr.Is6() {
			return "<redacted-ip>" + suffix
		}
		return tok
	})
	return s
}

// Fire implements logrus.Hook. It mutates entry.Data and entry.Message in place.
func (r *SensitiveFieldRedactor) Fire(entry *logrus.Entry) error {
	if !r.Enabled || entry == nil {
		return nil
	}
	entry.Message = redactErrorText(entry.Message)
	isAllow := false
	if a, ok := entry.Data["action"].(string); ok && a == "allow" {
		isAllow = true
	}
	for k, v := range entry.Data {
		if errVal, ok := v.(error); ok {
			entry.Data[k] = errors.New(redactErrorText(errVal.Error()))
			continue
		}
		s, ok := v.(string)
		if !ok {
			continue
		}
		if r.PseudonymizeAllowPII && isAllow && (k == "client_ip" || k == "sni") {
			entry.Data[k] = r.pseudonymize(s)
			continue
		}
		if _, hit := pathFields[k]; hit {
			entry.Data[k] = redactPath(s)
			continue
		}
		if _, hit := addrFields[k]; hit {
			entry.Data[k] = redactAddr(s)
			continue
		}
		if _, hit := opaqueFields[k]; hit {
			entry.Data[k] = "<redacted>"
			continue
		}
		if k == "key" {
			entry.Data[k] = redactRedisKey(s)
		}
	}
	return nil
}

// redactPath keeps only the basename — "/etc/ja4proxy/tls/server.crt" →
// "server.crt". Empty input stays empty.
func redactPath(p string) string {
	if p == "" {
		return p
	}
	return filepath.Base(p)
}

// redactAddr preserves the ":port" suffix and replaces the host portion.
// Handles both IPv4 ("10.0.0.5:443") and bracketed IPv6 ("[::1]:443").
// Unparsable inputs become the plain "<redacted>" sentinel.
func redactAddr(addr string) string {
	if addr == "" {
		return addr
	}
	// Bracketed IPv6: "[::1]:443"
	if strings.HasPrefix(addr, "[") {
		if close := strings.Index(addr, "]"); close > 0 && close+1 < len(addr) && addr[close+1] == ':' {
			port := addr[close+2:]
			for _, c := range port {
				if c < '0' || c > '9' {
					return "<redacted>"
				}
			}
			return "<redacted>:" + port
		}
		return "<redacted>"
	}
	// IPv4 or bare host: "10.0.0.5:443" or "hostname:443"
	if idx := strings.LastIndex(addr, ":"); idx > 0 && idx < len(addr)-1 {
		port := addr[idx+1:]
		for _, c := range port {
			if c < '0' || c > '9' {
				return "<redacted>"
			}
		}
		return "<redacted>:" + port
	}
	return "<redacted>"
}

// redactRedisKey keeps the category prefix up to the first ':' so that
// "redis: GET failed" entries still tell an operator which subsystem
// (ban, ja4, beacon, analytics) is involved. "ban:203.0.113.5" becomes
// "ban:<redacted>". Keys without a ':' are redacted wholesale.
func redactRedisKey(key string) string {
	if key == "" {
		return key
	}
	idx := strings.Index(key, ":")
	if idx <= 0 {
		return "<redacted>"
	}
	return key[:idx+1] + "<redacted>"
}
