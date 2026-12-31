package main

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestDoctor(t *testing.T) {
	for _, scenario := range []string{"ready", "hidden", "limited", "unknown", "no-policy", "group-hidden"} {
		t.Run(scenario, func(t *testing.T) {
			c := &http.Client{Transport: mock(func(r *http.Request) (*http.Response, error) {
				body := "{}"
				code := 200
				switch r.URL.Host {
				case "openidconnect.googleapis.com":
					body = `{"email":"reader@example.com"}`
				case "logging.googleapis.com":
					if scenario == "limited" {
						code = 429
					}
				case "policytroubleshooter.googleapis.com":
					body = `{"overallAccessState":"CAN_ACCESS"}`
					if scenario == "unknown" {
						body = `{"overallAccessState":"UNKNOWN_INFO"}`
					}
				case "cloudresourcemanager.googleapis.com":
					if !strings.HasSuffix(r.URL.Path, ":getIamPolicy") && !strings.HasSuffix(r.URL.Path, ":getEffectiveOrgPolicy") {
						t.Fatal("unexpected operation")
					}
				case "iam.googleapis.com":
					if strings.HasSuffix(r.URL.Path, "/denypolicies") {
						if scenario != "no-policy" {
							body = `{"policies":[{"name":"policies/demo"}]}`
						}
					} else if scenario == "hidden" {
						code = 403
					}
				case "cloudidentity.googleapis.com":
					if scenario == "group-hidden" {
						code = 403
					}
					body = `{"name":"groups/demo"}`
				default:
					t.Fatal(r.URL.Host)
				}
				res, _ := response(body)
				res.StatusCode = code
				return res, nil
			})}
			p := diagnoseAccess(c, doctorOptions{Project: "example", Org: "123", Group: "demo@example.com"})
			if (p.Readiness == "READY") != (scenario == "ready") {
				t.Fatal(p)
			}
			raw, _ := json.Marshal(p)
			want := map[string]string{"hidden": "iam.denypolicies.get", "limited": "HTTP 429", "unknown": "decision incomplete", "no-policy": "No sample policy", "group-hidden": "Group lookup unavailable"}
			if !strings.Contains(string(raw), want[scenario]) {
				t.Fatal(p)
			}
		})
	}
}
func TestDoctorNoScope(t *testing.T) {
	c := &http.Client{Transport: mock(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "openidconnect.googleapis.com" {
			t.Fatal(r.URL.Host)
		}
		return response("{}")
	})}
	p := diagnoseAccess(c, doctorOptions{})
	if p.Readiness != "PARTIAL" || p.Checks[0].Status != "UNKNOWN" {
		t.Fatal(p)
	}
}
