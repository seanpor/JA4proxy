package logging

import (
	"testing"
	"time"

	dto "github.com/prometheus/client_model/go"

	"github.com/seanpor/ja4proxy/internal/metrics"
)

type blockingWriter struct {
	release chan struct{}
}

func (b *blockingWriter) Write(p []byte) (int, error) {
	<-b.release
	return len(p), nil
}

func readLogDropped(t *testing.T) float64 {
	t.Helper()
	var m dto.Metric
	if err := metrics.LogDroppedTotal.Write(&m); err != nil {
		t.Fatal(err)
	}
	return m.GetCounter().GetValue()
}

func TestAsyncLogWriter_NeverBlocksWhenFull(t *testing.T) {
	release := make(chan struct{})
	aw := NewAsyncWriter(&blockingWriter{release: release}, 2)
	before := readLogDropped(t)

	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 100; i++ {
			_, _ = aw.Write([]byte("line\n"))
		}
	}()
	select {
	case <-done:
	case <-time.After(500 * time.Millisecond):
		close(release)
		t.Fatal("AsyncWriter.Write blocked while downstream writer was stalled")
	}
	close(release)
	_ = aw.Close()

	after := readLogDropped(t)
	if after <= before {
		t.Fatalf("expected ja4proxy_log_dropped_total to increment: before=%v after=%v", before, after)
	}
}
