package report

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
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

func TestPersistentEventsClampsLastBackoffToDeadline(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(`{"cancel":false}`))
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "token", false)
	// Initial backoff is 2s, much larger than Persist (120ms); client should
	// clamp the wait to the remaining deadline and make one final attempt.
	c.MaxBackoff = 30 * time.Second
	c.Persist = map[string]time.Duration{"finish": 120 * time.Millisecond}

	start := time.Now()
	reply, err := c.Post(context.Background(), "finish", Finish{})
	if err != nil {
		t.Fatalf("expected final attempt before deadline to succeed, got err: %v (calls=%d)", err, calls.Load())
	}
	if reply == nil || reply.Cancel {
		t.Fatalf("unexpected reply: %+v", reply)
	}
	if n := calls.Load(); n != 2 {
		t.Fatalf("calls = %d, want 2", n)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("took %s, expected <= 2s", d)
	}
}

func TestClientNoRetryOn4xx(t *testing.T) {
	for _, code := range []int{http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden} {
		t.Run(http.StatusText(code), func(t *testing.T) {
			var calls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				calls.Add(1)
				w.WriteHeader(code)
				_, _ = w.Write([]byte("  rejected by server  "))
			}))
			defer srv.Close()

			c := NewClient(srv.URL, "secret", false)
			c.Retries = 3
			c.MaxBackoff = 5 * time.Millisecond

			_, err := c.Post(context.Background(), "started", Started{})
			if err == nil {
				t.Fatalf("expected error for %d", code)
			}
			if !strings.Contains(err.Error(), "rejected by server") {
				t.Fatalf("error %q should include response body", err.Error())
			}
			if n := calls.Load(); n != 1 {
				t.Fatalf("4xx was retried: calls = %d, want 1", n)
			}
		})
	}
}

func TestClientRetries429And5xx(t *testing.T) {
	statuses := []int{http.StatusTooManyRequests, http.StatusInternalServerError, http.StatusBadGateway, http.StatusOK}
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		idx := int(calls.Add(1)) - 1
		if idx >= len(statuses) {
			idx = len(statuses) - 1
		}
		w.WriteHeader(statuses[idx])
		if statuses[idx] == http.StatusOK {
			_, _ = w.Write([]byte(`{"cancel":true}`))
		}
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "secret", false)
	c.Retries = 4
	c.MaxBackoff = 5 * time.Millisecond

	reply, err := c.Post(context.Background(), "progress", Progress{})
	if err != nil {
		t.Fatalf("expected recovery after 429/5xx, got: %v", err)
	}
	if !reply.Cancel {
		t.Fatalf("expected Cancel=true, got %+v", reply)
	}
	if n := calls.Load(); n != 4 {
		t.Fatalf("calls = %d, want 4", n)
	}
}

func TestClientNoFollowRedirect(t *testing.T) {
	var targetCalls atomic.Int32
	var leakedAuth atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetCalls.Add(1)
		if r.Header.Get("Authorization") != "" {
			leakedAuth.Store(true)
		}
		_, _ = w.Write([]byte(`{"cancel":false}`))
	}))
	defer target.Close()

	var origCalls atomic.Int32
	orig := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origCalls.Add(1)
		http.Redirect(w, r, target.URL+"/steal", http.StatusFound)
	}))
	defer orig.Close()

	c := NewClient(orig.URL, "super-secret-token", false)
	c.Retries = 3
	c.MaxBackoff = 5 * time.Millisecond

	_, err := c.Post(context.Background(), "started", Started{})
	if err == nil {
		t.Fatal("expected error on 302 redirect")
	}
	if !strings.Contains(err.Error(), "302") {
		t.Fatalf("error %q should mention 302", err.Error())
	}
	if n := targetCalls.Load(); n != 0 {
		t.Fatalf("redirect target was contacted %d times (leakedAuth=%v)", n, leakedAuth.Load())
	}
	if n := origCalls.Load(); n != 1 {
		t.Fatalf("3xx should not be retried: origCalls = %d, want 1", n)
	}
}

func TestClientHeaders(t *testing.T) {
	var gotAuth, gotCT, gotAccept, gotMethod, gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		gotCT = r.Header.Get("Content-Type")
		gotAccept = r.Header.Get("Accept")
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	c := NewClient(srv.URL+"/", "my-run-token", false)
	if _, err := c.Post(context.Background(), "started", Started{HostsTotal: 3}); err != nil {
		t.Fatalf("Post failed: %v", err)
	}
	if gotMethod != http.MethodPost || gotPath != "/started" {
		t.Fatalf("got %s %s, want POST /started", gotMethod, gotPath)
	}
	if gotAuth != "Bearer my-run-token" {
		t.Fatalf("Authorization = %q, want %q", gotAuth, "Bearer my-run-token")
	}
	if gotCT != "application/json" {
		t.Fatalf("Content-Type = %q, want application/json", gotCT)
	}
	if gotAccept != "application/json" {
		t.Fatalf("Accept = %q, want application/json", gotAccept)
	}
}

func TestClientInvalidJSONReply(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{broken json`))
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "token", false)
	c.Retries = 3
	c.MaxBackoff = 5 * time.Millisecond

	_, err := c.Post(context.Background(), "started", Started{})
	if err == nil {
		t.Fatal("expected error for invalid JSON reply")
	}
	if !strings.Contains(err.Error(), "invalid webui reply") {
		t.Fatalf("unexpected error: %v", err)
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("invalid JSON should not retry: calls = %d, want 1", n)
	}
}

func TestClientContextCancelAbortsRetry(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "token", false)
	c.Retries = 5
	c.MaxBackoff = 10 * time.Second

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()

	start := time.Now()
	_, err := c.Post(ctx, "progress", Progress{})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want context.DeadlineExceeded", err)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("cancel took %s, expected prompt abort", d)
	}
}

func TestNewClientInsecureTLS(t *testing.T) {
	cInsecure := NewClient("https://example.invalid", "tok", true)
	tr1 := cInsecure.http.Transport.(*http.Transport)
	if !tr1.TLSClientConfig.InsecureSkipVerify {
		t.Fatal("expected InsecureSkipVerify=true")
	}

	cSecure := NewClient("https://example.invalid", "tok", false)
	tr2 := cSecure.http.Transport.(*http.Transport)
	if tr2.TLSClientConfig.InsecureSkipVerify {
		t.Fatal("expected InsecureSkipVerify=false")
	}
}

// The job can ask not to verify the certificate, but not once the host is known to have a valid one.
func TestVerifiedHost(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		_, _ = w.Write([]byte(`{"cancel":false}`))
	}))
	defer srv.Close()
	old := verifiedDir
	verifiedDir = t.TempDir()
	defer func() { verifiedDir = old }()

	post := func() error {
		c := NewClient(srv.URL, "token", true)
		c.Retries = 0
		_, err := c.Post(context.Background(), "progress", Progress{})
		return err
	}
	if err := post(); err != nil {
		t.Fatalf("host not verified yet: %v", err)
	}
	if err := os.WriteFile(filepath.Join(verifiedDir, "127.0.0.1"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := post(); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("verified host: expected a certificate error, got %v", err)
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("%d requests, want 1", n)
	}
}
