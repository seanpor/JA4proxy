package logging

import (
	"io"
	"sync"

	"github.com/seanpor/ja4proxy/internal/metrics"
)

// AsyncWriter wraps an io.Writer with a bounded non-blocking channel so
// stdout/log-driver backpressure can never stall connection goroutines
// (Phase 882c, [OBS-03]). Dropped records increment ja4proxy_log_dropped_total.
type AsyncWriter struct {
	ch   chan []byte
	done chan struct{}
	once sync.Once
	mu   sync.RWMutex
	down bool
}

// NewAsyncWriter starts a background writer draining into w.
func NewAsyncWriter(w io.Writer, bufCap int) *AsyncWriter {
	if bufCap <= 0 {
		bufCap = 4096
	}
	aw := &AsyncWriter{
		ch:   make(chan []byte, bufCap),
		done: make(chan struct{}),
	}
	go func() {
		defer close(aw.done)
		for b := range aw.ch {
			if _, err := w.Write(b); err != nil {
				metrics.LogDroppedTotal.Inc()
			}
		}
	}()
	return aw
}

// Write copies p and enqueues it without blocking.
func (aw *AsyncWriter) Write(p []byte) (int, error) {
	aw.mu.RLock()
	if aw.down {
		aw.mu.RUnlock()
		metrics.LogDroppedTotal.Inc()
		return len(p), nil
	}
	buf := make([]byte, len(p))
	copy(buf, p)
	select {
	case aw.ch <- buf:
	default:
		metrics.LogDroppedTotal.Inc()
	}
	aw.mu.RUnlock()
	return len(p), nil
}

// Close flushes queued log lines and waits for the background writer to exit.
func (aw *AsyncWriter) Close() error {
	aw.once.Do(func() {
		aw.mu.Lock()
		aw.down = true
		close(aw.ch)
		aw.mu.Unlock()
	})
	<-aw.done
	return nil
}
