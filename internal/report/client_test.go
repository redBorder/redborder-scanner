package report

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// A webui restarting answers 502 for a while: the events that carry results
// wait for it, the others give up after Retries.
func TestPersistentEvents(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) <= 3 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_, _ = w.Write([]byte(`{"cancel":false}`))
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "token", false)
	c.Retries = 1
	c.MaxBackoff = 10 * time.Millisecond
	c.Persist = map[string]time.Duration{"finish": 5 * time.Second}

	if _, err := c.Post(context.Background(), "progress", Progress{}); err == nil {
		t.Fatal("progress: expected the error after its retries")
	}
	if n := calls.Load(); n != 2 {
		t.Fatalf("progress: %d calls, want 2", n)
	}
	if _, err := c.Post(context.Background(), "finish", Finish{}); err != nil {
		t.Fatalf("finish: %v", err)
	}
	if n := calls.Load(); n != 4 {
		t.Fatalf("finish: %d calls in all, want 4", n)
	}
}

func TestPersistentEventsGiveUp(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "token", false)
	c.MaxBackoff = 10 * time.Millisecond
	c.Persist = map[string]time.Duration{"finish": 300 * time.Millisecond}
	start := time.Now()
	if _, err := c.Post(context.Background(), "finish", Finish{}); err == nil {
		t.Fatal("expected an error once the time is over")
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("took %s", d)
	}
}
