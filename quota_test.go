package main

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestQuota(t *testing.T) {
	for _, permanent := range []bool{true, false} {
		n := 0
		c := &http.Client{Transport: mock(func(r *http.Request) (*http.Response, error) {
			n++
			res, _ := response("{}")
			if permanent || n == 1 {
				res.StatusCode = 429
				res.Header = http.Header{"Retry-After": []string{"10"}}
			}
			return res, nil
		})}
		err := postWithWait(c, "https://logging.googleapis.com/v2/entries:list", object{}, &object{}, func(d time.Duration) {
			if d < 10*time.Second {
				t.Fatal(d)
			}
		})
		if permanent && (err == nil || n != 4) || !permanent && (err != nil || n != 2) {
			t.Fatal(n, err)
		}
	}
}
func TestBoundedQuery(t *testing.T) {
	calls := 0
	c := &http.Client{Transport: mock(func(r *http.Request) (*http.Response, error) {
		calls++
		var b struct {
			PageSize int
			Filter   string
		}
		if json.NewDecoder(r.Body).Decode(&b) != nil || b.PageSize != 1 || !strings.Contains(b.Filter, "protoPayload.resourceName=") {
			t.Fatal(b)
		}
		return response(`{"entries":[{}],"nextPageToken":"next"}`)
	})}
	entries, err := readEntries(c, Options{Project: "demo", Last: time.Hour, Resource: "projects/demo", Limit: 1})
	if calls != 1 || err != nil || len(entries) != 1 {
		t.Fatal(calls, err)
	}
}

func TestQuotaHeader(t *testing.T) {
	c := &http.Client{Transport: quotaTransport{mock(func(r *http.Request) (*http.Response, error) {
		if r.Header.Get("X-Goog-User-Project") != "demo" {
			t.Fatal("missing quota header")
		}
		res, _ := response(`{"error":{"details":[{"reason":"SERVICE_DISABLED"}]}}`)
		res.StatusCode = 403
		return res, nil
	}), "demo"}}
	err := post(c, "https://policytroubleshooter.googleapis.com/v3/iam:troubleshoot", object{}, &object{})
	if err == nil || !strings.Contains(err.Error(), "GOOGLE_CLOUD_QUOTA_PROJECT") {
		t.Fatal(err)
	}
}
