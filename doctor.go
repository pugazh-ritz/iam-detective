package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
)

type doctorOptions struct{ Project, Org, Group, Format string }
type probeResult struct{ Check, Status, Detail string }
type preflight struct {
	Readiness string
	Checks    []probeResult
}

func (p *preflight) add(name, status, detail string) {
	p.Checks = append(p.Checks, probeResult{name, status, detail})
	if status != "OK" {
		p.Readiness = "PARTIAL"
	}
}

// Probe once per check. Avoid echoing raw API bodies, credentials or group lists.
func probe(c *http.Client, endpoint string, body object, out any) string {
	method := http.MethodGet
	var input io.Reader
	if body != nil {
		method = http.MethodPost
		b, _ := json.Marshal(body)
		input = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, "https://"+endpoint, input)
	if err != nil {
		return "Invalid request"
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := c.Do(req)
	if err != nil {
		return "Request failed. Check network and ADC."
	}
	defer res.Body.Close()
	if res.StatusCode == 429 {
		return "HTTP 429. Retry after quota recovery."
	}
	if res.StatusCode != 200 {
		var problem struct {
			Error struct{ Details []struct{ Reason string } }
		}
		_ = json.NewDecoder(res.Body).Decode(&problem)
		for _, d := range problem.Error.Details {
			switch d.Reason {
			case "SERVICE_DISABLED", "USER_PROJECT_DENIED":
				return fmt.Sprintf("HTTP %d %s. Check quota project and API access.", res.StatusCode, d.Reason)
			}
		}
		return fmt.Sprintf("HTTP %d", res.StatusCode)
	}
	if out != nil && json.NewDecoder(res.Body).Decode(out) != nil {
		return "Unreadable response"
	}
	return ""
}

func (p *preflight) check(c *http.Client, name, endpoint string, body object, out any, hint string) bool {
	if issue := probe(c, endpoint, body, out); issue != "" {
		if issue == "HTTP 403" {
			issue += ". Verify " + hint + "."
		}
		p.add(name, "CHECK", issue)
		return false
	}
	p.add(name, "OK", "")
	return true
}

func diagnoseAccess(c *http.Client, o doctorOptions) preflight {
	p := preflight{Readiness: "READY"}
	var id struct{ Email string }
	issue := probe(c, "openidconnect.googleapis.com/v1/userinfo", nil, &id)
	if issue != "" || !address.MatchString(id.Email) {
		if issue == "" {
			issue = "Email unavailable"
		}
		p.add("ADC identity", "UNKNOWN", issue)
	} else {
		p.add("ADC identity", "OK", id.Email)
	}
	if o.Project == "" {
		p.add("Project checks", "SKIP", "Supply --project for Logging and Troubleshooter.")
	} else {
		body := object{"resourceNames": []string{"projects/" + o.Project}, "pageSize": 1, "filter": fmt.Sprintf("protoPayload.status.code=7 AND timestamp>=%q", time.Now().UTC().Add(-time.Hour).Format(time.RFC3339))}
		p.check(c, "Cloud Logging", "logging.googleapis.com/v2/entries:list", body, nil, "logging.logEntries.list")
		if id.Email == "" || issue != "" || !address.MatchString(id.Email) {
			p.add("Troubleshooter", "SKIP", "Caller email unavailable.")
		} else {
			var result explanation
			tuple := object{"principal": id.Email, "permission": "resourcemanager.projects.get", "fullResourceName": "//cloudresourcemanager.googleapis.com/projects/" + o.Project}
			if p.check(c, "Troubleshooter API", "policytroubleshooter.googleapis.com/v3/iam:troubleshoot", object{"accessTuple": tuple}, &result, "diagnostic API access") {
				switch result.OverallAccessState {
				case "CAN_ACCESS", "CANNOT_ACCESS":
					if len(result.Errors) > 0 {
						p.add("Decision visibility", "CHECK", "Partial response.")
					}
				default:
					p.add("Decision visibility", "CHECK", "Project permission decision incomplete.")
				}
			}
		}
	}
	if o.Org == "" {
		p.add("Organization checks", "SKIP", "Supply --organization with the numeric ID.")
	} else {
		point := "cloudresourcemanager.googleapis.com/organizations/" + o.Org
		p.check(c, "Organization IAM", "cloudresourcemanager.googleapis.com/v3/organizations/"+o.Org+":getIamPolicy", object{"options": object{"requestedPolicyVersion": 3}}, nil, "resourcemanager.organizations.getIamPolicy")
		p.check(c, "Org Policy (effective)", "cloudresourcemanager.googleapis.com/v1/organizations/"+o.Org+":getEffectiveOrgPolicy", object{"constraint": "constraints/serviceuser.services"}, nil, "orgpolicy.policy.get")
		base := "iam.googleapis.com/v2/policies/" + url.PathEscape(point) + "/denypolicies"
		var page struct {
			Policies      []policy
			NextPageToken string
		}
		if p.check(c, "Deny policy list", base, nil, &page, "iam.denypolicies.list") {
			if len(page.Policies) == 0 {
				p.add("Deny policy read", "SKIP", "No sample policy returned.")
			} else {
				for _, item := range page.Policies[:min(3, len(page.Policies))] {
					key := item.Name[strings.LastIndex(item.Name, "/")+1:]
					if !policyID.MatchString(key) {
						p.add("Deny policy read", "CHECK", "Unexpected policy ID.")
						continue
					}
					p.check(c, "Read "+key, base+"/"+key, nil, nil, "iam.denypolicies.get")
				}
				if len(page.Policies) > 3 || page.NextPageToken != "" {
					p.add("Remaining policies", "SKIP", "Sample limited to three policies.")
				}
			}
		} else {
			p.add("Deny policy read", "SKIP", "List unavailable.")
		}
	}
	if o.Group == "" {
		p.add("Group visibility", "SKIP", "Supply --group to test membership visibility.")
	} else {
		var g struct{ Name string }
		if p.check(c, "Group lookup", "cloudidentity.googleapis.com/v1/groups:lookup?groupKey.id="+url.QueryEscape(o.Group), nil, &g, "group visibility and address") {
			if !groupID.MatchString(g.Name) {
				p.add("Nested membership", "SKIP", "Group ID unavailable.")
			} else {
				p.check(c, "Nested membership", "cloudidentity.googleapis.com/v1/"+g.Name+"/memberships:searchTransitiveMemberships?pageSize=1", nil, nil, "transitive membership visibility")
			}
		} else {
			p.add("Nested membership", "SKIP", "Group lookup unavailable.")
		}
	}
	return p
}

func doctorCommand() *cobra.Command {
	var o doctorOptions
	cmd := &cobra.Command{Use: "doctor", Short: "Check read-only diagnostic access using application default credentials", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if o.Project != "" && !regexp.MustCompile(`^[a-zA-Z0-9-]+$`).MatchString(o.Project) {
			return fmt.Errorf("invalid project ID")
		}
		if o.Org != "" && !regexp.MustCompile(`^[0-9]+$`).MatchString(o.Org) {
			return fmt.Errorf("use a numeric organization ID")
		}
		if o.Group != "" && !address.MatchString(o.Group) {
			return fmt.Errorf("use a group email")
		}
		if o.Format != "json" && o.Format != "text" {
			return fmt.Errorf("choose text or json")
		}
		ctx, cancel := context.WithTimeout(cmd.Context(), 90*time.Second)
		defer cancel()
		c, err := cloudClient(ctx)
		var p preflight
		if err != nil {
			p.add("ADC", "CHECK", "Application Default Credentials unavailable. Check gcloud auth application-default login.")
		} else {
			c.Timeout = 15 * time.Second
			p = diagnoseAccess(c, o)
		}
		w := cmd.OutOrStdout()
		if o.Format == "json" {
			if err := json.NewEncoder(w).Encode(p); err != nil {
				return err
			}
		} else {
			fmt.Fprintf(w, "\nIAM Detective   |   Diagnostic readiness   %s\n\n", p.Readiness)
			tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
			for _, x := range p.Checks {
				fmt.Fprintf(tw, "  %s\t%s\t%s\n", x.Status, x.Check, x.Detail)
			}
			tw.Flush()
			fmt.Fprintln(w, "\nChecks apply only to the sampled resources and current credentials.")
		}
		if p.Readiness != "READY" {
			return partialResults
		}
		return nil
	}}
	f := cmd.Flags()
	f.StringVar(&o.Project, "project", os.Getenv("GOOGLE_CLOUD_PROJECT"), "project ID for Logging and Troubleshooter")
	f.StringVar(&o.Org, "organization", "", "organization ID for IAM and deny policy reads")
	f.StringVar(&o.Group, "group", "", "group email for nested membership visibility")
	f.StringVar(&o.Format, "format", "text", "text or json")
	return cmd
}
