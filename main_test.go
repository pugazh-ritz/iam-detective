package main

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

type mock func(*http.Request) (*http.Response, error)

func (m mock) RoundTrip(r *http.Request) (*http.Response, error) { return m(r) }
func response(s string) (*http.Response, error) {
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(s))}, nil
}
func TestMismatch(t *testing.T) {
	entries, err := readEntries(nil, Options{File: "testdata/incident.json"})
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	c := &http.Client{Transport: mock(func(r *http.Request) (*http.Response, error) {
		calls++
		var b struct {
			AccessTuple struct {
				Principal, Permission, FullResourceName string
				ConditionContext                        struct{ Request struct{ ReceiveTime string } }
			}
		}
		if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
			t.Fatal(err)
		}
		a := b.AccessTuple
		check := entries[0].ProtoPayload.AuthorizationInfo[calls-1]
		if a.Principal != "example@example.com" || a.Permission != check.Permission || a.FullResourceName != check.Resource || a.ConditionContext.Request.ReceiveTime != "2026-01-01T10:00:00Z" || r.URL.Path != "/v3/iam:troubleshoot" {
			t.Fatal(a)
		}
		return response(`{"overallAccessState":"CAN_ACCESS"}`)
	})}
	e := entries[0]
	r := analyze(c, e)
	if calls != 2 || r.Checks[1].Finding != "Mismatch" || r.Checks[0].Finding != "Consistent" {
		t.Fatal(r)
	}
	e.ProtoPayload.AuthorizationInfo[1].Granted = nil
	if analyze(nil, e).Checks[1].Recorded != "UNKNOWN" {
		t.Fatal("missing grant inferred")
	}
	e.ProtoPayload.AuthorizationInfo = nil
	if !strings.Contains(analyze(c, e).Summary, "Inconclusive") {
		t.Fatal("missing checks")
	}
}
func TestPagination(t *testing.T) {
	n := 0
	c := &http.Client{Transport: mock(func(r *http.Request) (*http.Response, error) {
		n++
		if n == 1 {
			return response(`{"nextPageToken":"next"}`)
		}
		b, _ := io.ReadAll(r.Body)
		if !strings.Contains(string(b), `"pageToken":"next"`) {
			t.Fatal(string(b))
		}
		return response(`{"entries":[{"insertId":"example"}]}`)
	})}
	entries, err := readEntries(c, Options{Project: "demo", Last: 1000000000})
	if err != nil || len(entries) != 1 || n != 2 {
		t.Fatal(entries, err)
	}
}
func TestUnknownAndPartial(t *testing.T) {
	for _, s := range []string{`{"overallAccessState":"UNKNOWN_INFO"}`, `{"overallAccessState":"CAN_ACCESS","errors":[{}]}`, `{}`} {
		c := &http.Client{Transport: mock(func(*http.Request) (*http.Response, error) { return response(s) })}
		entries, _ := readEntries(nil, Options{File: "testdata/incident.json"})
		if analyze(c, entries[0]).Checks[1].Finding != "Insufficient evidence" {
			t.Fatal(s)
		}
	}
}

func TestRelativeDuplicate(t *testing.T) {
	var e Entry
	e.ProtoPayload.AuthenticationInfo.PrincipalEmail = "user@example.com"
	denied := false
	a := Check{Resource: "projects/demo/services/example.googleapis.com", Permission: "serviceusage.services.enable", Granted: &denied}
	b := a
	b.ResourceAttributes.Name = b.Resource
	b.ResourceAttributes.Service = "serviceusage.googleapis.com"
	e.ProtoPayload.AuthorizationInfo = []Check{a, b}
	calls := 0
	c := &http.Client{Transport: mock(func(r *http.Request) (*http.Response, error) {
		calls++
		return response(`{"overallAccessState":"CAN_ACCESS"}`)
	})}
	report := analyze(c, e)
	if calls != 1 || len(report.Checks) != 2 || report.Checks[0].Resource != "//serviceusage.googleapis.com/"+a.Resource || report.Checks[1].Finding != "Mismatch" {
		t.Fatal(calls, report)
	}
	a.ResourceAttributes.Name = a.Resource
	a.ResourceAttributes.Service = "different.googleapis.com"
	if resolve(a, []Check{a, b}) != a.Resource {
		t.Fatal("conflicting service inferred")
	}
}
