package main

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEdgeAPI(t *testing.T) {
	for _, tc := range []struct {
		name           string
		status         int
		body, expected string
	}{
		{"quota", 429, "{}", "ERROR HTTP 429"},
		{"forbidden", 403, "{}", "ERROR HTTP 403"},
		{"malformed", 200, "{", "ERROR"},
		{"partial", 200, `{"overallAccessState":"CAN_ACCESS","errors":[{}]}`, "INCOMPLETE"},
		{"conditional", 200, `{"overallAccessState":"UNKNOWN_CONDITIONAL"}`, "UNKNOWN_CONDITIONAL"},
		{"missing", 200, "{}", "INCOMPLETE"},
		{"denied", 200, `{"overallAccessState":"CANNOT_ACCESS"}`, "CANNOT_ACCESS"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &http.Client{Transport: mock(func(r *http.Request) (*http.Response, error) {
				res, _ := response(tc.body)
				res.StatusCode = tc.status
				return res, nil
			})}
			entries, err := readEntries(nil, Options{File: "testdata/incident.json"})
			if err != nil {
				t.Fatal(err)
			}
			x := analyze(c, entries[0]).Checks[1]
			if !strings.HasPrefix(x.Evaluation, tc.expected) {
				t.Fatal(x)
			}
			if tc.name == "denied" {
				if x.Finding != "Consistent" {
					t.Fatal(x)
				}
			} else if x.Finding != "Insufficient evidence" {
				t.Fatal(x)
			}
		})
	}
}
func TestEdgeInputs(t *testing.T) {
	for _, name := range []string{"caller", "permission", "resource", "ambiguous", "no_checks", "missing_grant"} {
		t.Run(name, func(t *testing.T) {
			entries, _ := readEntries(nil, Options{File: "testdata/incident.json"})
			e := entries[0]
			p := &e.ProtoPayload
			p.AuthorizationInfo = p.AuthorizationInfo[:1]
			a := &p.AuthorizationInfo[0]
			switch name {
			case "caller":
				p.AuthenticationInfo.PrincipalEmail = ""
			case "permission":
				a.Permission = ""
			case "resource":
				a.Resource = ""
			case "ambiguous":
				a.Resource = "projects/example"
			case "no_checks":
				p.AuthorizationInfo = nil
			case "missing_grant":
				a.Granted = nil
			}
			calls := 0
			c := &http.Client{Transport: mock(func(*http.Request) (*http.Response, error) {
				calls++
				return response(`{"overallAccessState":"CAN_ACCESS"}`)
			})}
			r := analyze(c, e)
			if name == "missing_grant" {
				if r.Checks[0].Recorded != "UNKNOWN" || r.Checks[0].Finding == "Mismatch" {
					t.Fatal(r)
				}
				return
			}
			if calls != 0 {
				t.Fatal("unexpected evaluation")
			}
		})
	}
}
func TestEdgeGroup(t *testing.T) {
	for _, tc := range []struct{ name, body, want string }{
		{"omitted", "{}", "unknown"}, {"negative", `{"hasMembership":false}`, "nonmember"}, {"positive", `{"hasMembership":true}`, "member"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &http.Client{Transport: mock(func(r *http.Request) (*http.Response, error) {
				if strings.HasSuffix(r.URL.Path, ":lookup") {
					return response(`{"name":"groups/test"}`)
				}
				return response(tc.body)
			})}
			if membership(c, "a@example.com", "b@example.com") != tc.want {
				t.Fatal("incorrect membership")
			}
		})
	}
}
func TestEdgePartialList(t *testing.T) {
	c := &http.Client{Transport: mock(func(r *http.Request) (*http.Response, error) {
		if r.URL.Query().Get("pageToken") == "" {
			return response(`{"nextPageToken":"next"}`)
		}
		res, _ := response("{}")
		res.StatusCode = 429
		return res, nil
	})}
	notes, failed := inspectScope(c, "//cloudresourcemanager.googleapis.com/projects/example", "x", "a", "")
	if !failed || len(notes) != 1 || !strings.Contains(notes[0], "incomplete: HTTP 429") {
		t.Fatal(notes)
	}
}
func TestEdgeNull(t *testing.T) {
	path := filepath.Join(t.TempDir(), "empty.json")
	if err := os.WriteFile(path, []byte("null"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readEntries(nil, Options{File: path}); err == nil {
		t.Fatal("null incorrectly accepted as an empty array")
	}
}
func TestEdgeRepeatedPage(t *testing.T) {
	n := 0
	c := &http.Client{Transport: mock(func(r *http.Request) (*http.Response, error) {
		n++
		if n > 2 {
			res, _ := response("{}")
			res.StatusCode = 500
			return res, nil
		}
		return response(`{"nextPageToken":"same"}`)
	})}
	_, err := readEntries(c, Options{Project: "example", Last: 1})
	if err == nil || n > 2 {
		t.Fatal("repeated token followed")
	}
}
func TestEdgeExitStatus(t *testing.T) {
	for _, v := range []struct {
		name   string
		x      Result
		failed bool
	}{
		{"api", Result{Evaluation: "ERROR HTTP 403"}, true},
		{"partial", Result{Evaluation: "INCOMPLETE"}, true},
		{"limited", Result{Evidence: Evidence{ReadFailed: true}}, true},
		{"unknown", Result{Evaluation: "UNKNOWN_INFO"}, false},
	} {
		t.Run(v.name, func(t *testing.T) {
			if (lookupStatus([]Report{{Checks: []Result{v.x}}}) != nil) != v.failed {
				t.Fatal(v.name)
			}
		})
	}
}

func TestEdgeDenyLoop(t *testing.T) {
	n := 0
	c := &http.Client{Transport: mock(func(r *http.Request) (*http.Response, error) {
		n++
		if n > 2 {
			t.Fatal("repeated token followed")
		}
		return response(`{"nextPageToken":"same"}`)
	})}
	_, failed := inspectScope(c, "//cloudresourcemanager.googleapis.com/projects/example", "x", "a", "")
	if !failed || n != 2 {
		t.Fatal(n)
	}
}
