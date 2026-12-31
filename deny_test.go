package main

import (
	"net/http"
	"strings"
	"testing"
)

func TestGrantWithUnknownDeny(t *testing.T) {
	entries, err := readEntries(nil, Options{File: "testdata/incident.json"})
	if err != nil {
		t.Fatal(err)
	}
	e := entries[0]
	e.ProtoPayload.AuthorizationInfo = e.ProtoPayload.AuthorizationInfo[1:]
	c := &http.Client{Transport: mock(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Host {
		case "policytroubleshooter.googleapis.com":
			return response(`{"overallAccessState":"UNKNOWN_INFO","accessTuple":{"permissionFqdn":"iam.googleapis.com/serviceAccounts.actAs"},"allowPolicyExplanation":{"allowAccessState":"ALLOW_ACCESS_STATE_GRANTED","explainedPolicies":[{"fullResourceName":"//cloudresourcemanager.googleapis.com/organizations/123"}]},"denyPolicyExplanation":{"denyAccessState":"DENY_ACCESS_STATE_UNKNOWN_INFO"}}`)
		case "iam.googleapis.com":
			if strings.HasSuffix(r.URL.Path, "/demo") {
				return response(`{"name":"demo","updateTime":"2026-03-01T00:00:00Z","rules":[{"denyRule":{"deniedPermissions":["iam.googleapis.com/serviceAccounts.*"],"deniedPrincipals":["principalSet://goog/public:all"],"exceptionPrincipals":["principalSet://goog/group/team@example.com"],"denialCondition":{"expression":"true"}}}]}`)
			}
			if r.URL.Query().Get("pageToken") == "" {
				return response(`{"nextPageToken":"more"}`)
			}
			return response(`{"policies":[{"name":"policies/demo"}]}`)
		case "cloudidentity.googleapis.com":
			if strings.HasSuffix(r.URL.Path, ":lookup") {
				return response(`{"name":"groups/abc"}`)
			}
			return response(`{"hasMembership":true}`)
		}
		t.Fatal(r.URL)
		return nil, nil
	})}
	x := analyze(c, e, true).Checks[0]
	if x.Finding != "Insufficient evidence" || x.Evaluation != "UNKNOWN_INFO" || x.Evidence.Allow != "ALLOW_ACCESS_STATE_GRANTED" || x.Evidence.Deny != "DENY_ACCESS_STATE_UNKNOWN_INFO" {
		t.Fatal(x)
	}
	for _, want := range []string{"after event", "membership: member", "Condition unevaluated"} {
		if !strings.Contains(strings.Join(x.Evidence.Findings, " "), want) {
			t.Fatal(x)
		}
	}
}
func TestVisibilityAndExclusions(t *testing.T) {
	c := &http.Client{Transport: mock(func(r *http.Request) (*http.Response, error) {
		res, _ := response("{}")
		res.StatusCode = 403
		return res, nil
	})}
	if membership(c, "team@example.com", "user@example.com") != "unknown" {
		t.Fatal("hidden membership")
	}
	notes, failed := inspectScope(c, "//cloudresourcemanager.googleapis.com/projects/demo", "x", "a", "")
	if !failed || !strings.Contains(notes[0], "403") {
		t.Fatal("hidden list")
	}
	r := rule{DeniedPermissions: []string{"example.googleapis.com/items.*"}, ExceptionPermissions: []string{"example.googleapis.com/items.get"}}
	if inspectRule(c, policy{}, r, "example.googleapis.com/items.get", "", "") != "" {
		t.Fatal("permission exception")
	}
}
