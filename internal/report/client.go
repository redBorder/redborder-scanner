package report

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Client posts the run events to the webui:
//
//	POST {callback}/started   Started
//	POST {callback}/progress  Progress
//	POST {callback}/hosts     HostsBatch
//	POST {callback}/finish    Finish
//
// Every request carries "Authorization: Bearer <run token>". The webui
// answers {"cancel": true} when the user asked to stop the run.
type Client struct {
	base  string
	token string
	http  *http.Client
	// Retries for transient errors (network, 5xx).
	Retries int
	// Events whose loss would lose results (the hosts found, the end of the
	// run): retried for this long instead of Retries times, so that a
	// restart of the webui (an update) does not leave the run orphaned.
	Persist map[string]time.Duration
	// Longest wait between two attempts.
	MaxBackoff time.Duration
}

// PersistFor is how long the hosts and finish events are retried.
const PersistFor = 10 * time.Minute

// Reply is the webui answer to any event.
type Reply struct {
	Cancel bool   `json:"cancel"`
	Error  string `json:"error"`
}

// verifiedDir has one file per host of the manager whose certificate was valid
// once in this sensor (cookbook rb-common creates them).
var verifiedDir = "/etc/redborder/manager-tls"

// hostVerified tells if the certificate of the host must always be verified.
func hostVerified(callbackURL string) bool {
	u, err := url.Parse(callbackURL)
	if err != nil {
		return false
	}
	_, err = os.Stat(filepath.Join(verifiedDir, u.Hostname()))
	return err == nil
}

// NewClient builds a client for one run. insecureTLS is ignored when the
// certificate of the host is already known to be valid.
func NewClient(callbackURL, token string, insecureTLS bool) *Client {
	insecureTLS = insecureTLS && !hostVerified(callbackURL)
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: insecureTLS} //nolint:gosec // only until rb-common checks the certificate, opt-in per job
	return &Client{
		base:  strings.TrimRight(callbackURL, "/"),
		token: token,
		http: &http.Client{
			Transport: tr,
			Timeout:   60 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		Retries:    4,
		Persist:    map[string]time.Duration{"hosts": PersistFor, "finish": PersistFor},
		MaxBackoff: 30 * time.Second,
	}
}

// Post sends one event. Permanent errors (4xx) are not retried.
func (c *Client) Post(ctx context.Context, event string, body any) (*Reply, error) {
	payload, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	var lastErr error
	backoff := 2 * time.Second
	if c.MaxBackoff > 0 && backoff > c.MaxBackoff {
		backoff = c.MaxBackoff
	}
	persist, persistent := c.Persist[event]
	deadline := time.Now().Add(persist)
	lastAttempt := false
	for attempt := 0; persistent || attempt <= c.Retries; attempt++ {
		if attempt > 0 {
			wait := backoff
			if persistent {
				if lastAttempt {
					break
				}
				rem := time.Until(deadline)
				if rem <= 0 {
					break
				}
				if wait >= rem {
					wait = rem
					lastAttempt = true
				}
			}
			timer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, ctx.Err()
			case <-timer.C:
			}
			backoff *= 2
			if c.MaxBackoff > 0 && backoff > c.MaxBackoff {
				backoff = c.MaxBackoff
			}
		}
		reply, retry, err := c.post(ctx, event, payload)
		if err == nil {
			return reply, nil
		}
		lastErr = err
		if !retry {
			break
		}
	}
	return nil, lastErr
}

func (c *Client) post(ctx context.Context, event string, payload []byte) (*Reply, bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+"/"+event, bytes.NewReader(payload))
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.token)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, true, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests {
		return nil, true, fmt.Errorf("%s: webui answered %d", event, resp.StatusCode)
	}
	if resp.StatusCode >= 300 {
		return nil, false, fmt.Errorf("%s: webui answered %d: %s", event, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var r Reply
	if len(bytes.TrimSpace(body)) > 0 {
		if err := json.Unmarshal(body, &r); err != nil {
			return nil, false, fmt.Errorf("%s: invalid webui reply: %w", event, err)
		}
	}
	return &r, false, nil
}
