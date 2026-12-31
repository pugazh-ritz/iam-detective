package main

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestReportConflictingChecks(t *testing.T) {
	x := Result{Resource: "//example", Permission: "demo.get", Recorded: "DENIED", Evaluation: "UNKNOWN_INFO", Evidence: Evidence{Allow: "ALLOW_ACCESS_STATE_GRANTED", Deny: "DENY_ACCESS_STATE_UNKNOWN_INFO", Findings: []string{"HTTP 429", "HTTP 403", "membership: unknown"}}}
	y := x
	y.Recorded = "GRANTED"
	r := Report{Checks: []Result{x, x, y}}
	r.NextSteps = nextSteps(r)
	var b strings.Builder
	printReports(&b, []Report{r})
	for _, wanted := range []string{"2 identical results", "Recorded  granted", "Recorded  denied", "Rate limited", "authorized reviewer", "nested membership"} {
		if strings.Count(b.String(), wanted) != 1 {
			t.Fatal(wanted, b.String())
		}
	}
	if strings.Contains(b.String(), "UNKNOWN_INFO") || len(r.Checks) != 3 {
		t.Fatal("raw enum or lost evidence")
	}
}
func TestScanCache(t *testing.T) {
	calls := 0
	tr := newScanTransport(mock(func(*http.Request) (*http.Response, error) {
		calls++
		r, _ := response(`{"name":"demo"}`)
		if calls == 1 {
			r.StatusCode = 429
		}
		return r, nil
	}))
	tr.wait = time.Millisecond
	c := &http.Client{Transport: tr}
	for i := 0; i < 3; i++ {
		var p policy
		if read(c, "https://iam.googleapis.com/v2/policies/example", &p) != nil || p.Name != "demo" {
			t.Fatal(i)
		}
	}
	if calls != 2 {
		t.Fatal(calls)
	}
}

func TestCompactSummary(t *testing.T) {
	x := Result{Permission: "demo.get", Resource: "//api.example/projects/demo/services/example", Recorded: "DENIED", Evaluation: "UNKNOWN_INFO", Evidence: Evidence{ReadFailed: true, Allow: "ALLOW_ACCESS_STATE_GRANTED", Deny: "DENY_ACCESS_STATE_UNKNOWN_INFO", Findings: []string{"HTTP 429", "HTTP 429"}}}
	r := Report{Service: "api.example", Caller: "user@example.com", Checks: []Result{x, x}}
	other := r
	other.Caller = "user@example.org"
	var b strings.Builder
	printSummary(&b, []Report{r, r, other})
	for _, s := range []string{"user@example.com", "user@example.org", "(429)", "demo.get", "3 denied requests", "Partial results"} {
		if strings.Count(b.String(), s) != 1 {
			t.Fatalf("missing or repeated %s: %s", s, b.String())
		}
	}
	if !strings.Contains(strings.Join(strings.Fields(b.String()), " "), "user@example.com 2 denied granted unknown unknown") {
		t.Fatal(b.String())
	}
}
