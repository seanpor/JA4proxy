package logging

import (
	"errors"
	"strings"
	"testing"

	"github.com/sirupsen/logrus"
)

func TestSensitiveFieldRedactor_DefaultsOnAndRedactsErrorsAndAllowPII(t *testing.T) {
	t.Setenv("ENVIRONMENT", "")
	t.Setenv("LOG_PSEUDONYMIZE_ALLOW_PII", "true")
	t.Setenv("LOG_HMAC_KEY", "unit-hmac-key")

	r := NewSensitiveFieldRedactor()
	if !r.Enabled {
		t.Fatal("expected SensitiveFieldRedactor to default Enabled=true when ENVIRONMENT is unset")
	}

	entry := &logrus.Entry{
		Data: logrus.Fields{
			"action":      "allow",
			"client_ip":   "203.0.113.5",
			"sni":         "secret.example.com",
			"dst_ip":      "10.0.0.5:443",
			"host":        "internal.local",
			"remote_addr": "198.51.100.2:12345",
			"err":         errors.New("dial 10.0.0.5: token=supersecret"),
		},
	}
	if err := r.Fire(entry); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(entry.Data["client_ip"].(string), "hmac:") {
		t.Fatalf("expected pseudonymized client_ip, got %v", entry.Data["client_ip"])
	}
	if !strings.HasPrefix(entry.Data["sni"].(string), "hmac:") {
		t.Fatalf("expected pseudonymized sni, got %v", entry.Data["sni"])
	}
	if strings.Contains(entry.Data["dst_ip"].(string), "10.0.0.5") {
		t.Fatalf("dst_ip leaked: %v", entry.Data["dst_ip"])
	}
	errStr := entry.Data["err"].(error).Error()
	if strings.Contains(errStr, "10.0.0.5") || strings.Contains(errStr, "supersecret") {
		t.Fatalf("error string leaked IP/token: %q", errStr)
	}
}
