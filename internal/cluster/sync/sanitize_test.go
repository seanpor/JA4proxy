package sync

import "testing"

func TestSanitizeSyncOp_CollapsesUnknownToUnknown(t *testing.T) {
	for _, op := range []string{"set", "sadd", "srem", "zadd", "del"} {
		if got := sanitizeSyncOp(op); got != op {
			t.Fatalf("sanitizeSyncOp(%q) = %q, want %q", op, got, op)
		}
	}
	if got := sanitizeSyncOp("attacker_random_12345"); got != "unknown" {
		t.Fatalf("expected unknown label collapse, got %q", got)
	}
}
