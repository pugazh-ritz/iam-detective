package main

import (
	"bytes"
	"io"
	"net/http"
	"sync"
	"time"
)

type snapshot struct {
	status int
	body   []byte
}
type scanTransport struct {
	base  http.RoundTripper
	mu    sync.Mutex
	cache map[string]snapshot
	wait  time.Duration
}

func newScanTransport(base http.RoundTripper) *scanTransport {
	return &scanTransport{base: base, cache: map[string]snapshot{}, wait: 5 * time.Second}
}
func (t *scanTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method != "GET" || (r.URL.Host != "iam.googleapis.com" && r.URL.Host != "cloudidentity.googleapis.com") {
		return t.base.RoundTrip(r)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	key := r.URL.String()
	if v, ok := t.cache[key]; ok {
		return &http.Response{StatusCode: v.status, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(v.body)), Request: r}, nil
	}
	res, err := t.base.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	if res.StatusCode == 429 && t.wait > 0 && res.Header.Get("Retry-After") == "" {
		res.Body.Close()
		select {
		case <-r.Context().Done():
			return nil, r.Context().Err()
		case <-time.After(t.wait):
		}
		t.wait = 0
		res, err = t.base.RoundTrip(r)
		if err != nil {
			return nil, err
		}
	}
	if res.StatusCode == 200 || res.StatusCode == 403 || res.StatusCode == 429 {
		data, err := io.ReadAll(res.Body)
		res.Body.Close()
		if err != nil {
			return nil, err
		}
		res.Body = io.NopCloser(bytes.NewReader(data))
		if len(t.cache) < 256 && len(data) < 256*1024 {
			t.cache[key] = snapshot{res.StatusCode, data}
		}
	}
	return res, nil
}
