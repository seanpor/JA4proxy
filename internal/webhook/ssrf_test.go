package webhook

import (
	"net"
	"testing"
	"time"
)

func TestWebhookIsPrivateIP_BlocksCGNATAndNAT64(t *testing.T) {
	t.Setenv("JA4PROXY_TEST_ALLOW_LOOPBACK", "")
	blocked := []string{
		"100.64.0.1",
		"100.100.100.200",
		"198.18.0.1",
		"224.0.0.1",
		"64:ff9b::169.254.169.254",
		"64:ff9b:1::10.0.0.1",
		"::ffff:127.0.0.1",
		"::ffff:100.64.0.1",
		"::ffff:169.254.169.254",
	}
	for _, s := range blocked {
		ip := net.ParseIP(s)
		if !isPrivateIP(ip) {
			t.Fatalf("expected %s to be blocked by isPrivateIP", s)
		}
	}
	if isPrivateIP(net.ParseIP("1.1.1.1")) {
		t.Fatal("expected 1.1.1.1 to be allowed")
	}
	tr := newSafeTransport(time.Second)
	if tr.Proxy != nil {
		t.Fatal("expected Transport.Proxy == nil to prevent env-proxy SSRF bypass")
	}
}
