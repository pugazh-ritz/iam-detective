package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/oauth2/google"
)

type object = map[string]any
type Check struct {
	Resource, Permission string
	Granted              *bool
	ResourceAttributes   struct{ Service, Name string }
}
type Entry struct {
	InsertID, Timestamp string
	ProtoPayload        struct {
		ServiceName, MethodName, ResourceName string
		AuthenticationInfo                    struct{ PrincipalEmail string }
		RequestMetadata                       struct{ RequestAttributes struct{ Time string } }
		Status                                struct{ Code int }
		AuthorizationInfo                     []Check
	}
}
type Result struct {
	Resource, Permission, Recorded, Evaluation, Finding string
	Evidence                                            Evidence
}
type Report struct {
	InsertID, Timestamp, Caller, Service, Method, Target, RequestTime string
	Checks                                                            []Result
	Summary                                                           string
}
type Options struct {
	File, Project, Principal, Format string
	Last                             time.Duration
	Live, Inspect                    bool
}

func post(c *http.Client, url string, body object, out any) error {
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	resp, err := c.Post(url, "application/json", bytes.NewReader(b))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

func readEntries(c *http.Client, o Options) ([]Entry, error) {
	var entries []Entry
	if o.File != "" {
		b, err := os.ReadFile(o.File)
		if err != nil {
			return nil, err
		}
		if err = json.Unmarshal(b, &entries); err != nil {
			return nil, fmt.Errorf("expected JSON array of log entries: %w", err)
		}
		return entries, nil
	}
	if !regexp.MustCompile("^[a-zA-Z0-9-]+$").MatchString(o.Project) || o.Last <= 0 {
		return nil, fmt.Errorf("provide --project and a positive --last duration")
	}
	now := time.Now().UTC()
	filter := fmt.Sprintf("protoPayload.status.code=7 AND timestamp>=%q AND timestamp<=%q", now.Add(-o.Last).Format(time.RFC3339Nano), now.Format(time.RFC3339Nano))
	if o.Principal != "" {
		filter += fmt.Sprintf(" AND protoPayload.authenticationInfo.principalEmail=%q", o.Principal)
	}
	body := object{"resourceNames": []string{"projects/" + o.Project}, "filter": filter, "orderBy": "timestamp desc", "pageSize": 100}
	for {
		var page struct {
			Entries       []Entry
			NextPageToken string
		}
		if err := post(c, "https://logging.googleapis.com/v2/entries:list", body, &page); err != nil {
			return nil, fmt.Errorf("logging query incomplete: %w", err)
		}
		entries = append(entries, page.Entries...)
		if page.NextPageToken == "" {
			return entries, nil
		}
		body["pageToken"] = page.NextPageToken
	}
}

func evaluate(c *http.Client, r Report, a Check, scan bool, info *Evidence) string {
	if c == nil {
		return "OFFLINE"
	}
	if !strings.Contains(r.Caller, "@") || a.Permission == "" || !strings.HasPrefix(a.Resource, "//") {
		return "SKIPPED_MISSING_OR_UNSUPPORTED_TUPLE"
	}
	tuple := object{"principal": r.Caller, "permission": a.Permission, "fullResourceName": a.Resource}
	if _, err := time.Parse(time.RFC3339Nano, r.RequestTime); err == nil {
		tuple["conditionContext"] = object{"request": object{"receiveTime": r.RequestTime}}
	}
	var reply explanation
	err := post(c, "https://policytroubleshooter.googleapis.com/v3/iam:troubleshoot", object{"accessTuple": tuple}, &reply)
	if err != nil {
		return "ERROR " + err.Error()
	}
	info.Allow = reply.AllowPolicyExplanation.AllowAccessState
	info.Deny = reply.DenyPolicyExplanation.DenyAccessState
	if scan {
		info.Findings = inspect(c, reply, r)
	}
	if len(reply.Errors) > 0 || reply.OverallAccessState == "" {
		return "INCOMPLETE"
	}
	return reply.OverallAccessState
}

// Resolve relative names only from consistent metadata for this exact check.
func resolve(a Check, checks []Check) string {
	if !strings.HasPrefix(a.Resource, "projects/") {
		return a.Resource
	}
	service := ""
	for _, other := range checks {
		if other.Resource != a.Resource || other.Permission != a.Permission {
			continue
		}
		attr := other.ResourceAttributes
		if attr.Service == "" {
			continue
		}
		if attr.Name != a.Resource || (service != "" && service != attr.Service) || !serviceHost.MatchString(attr.Service) {
			return a.Resource
		}
		service = attr.Service
	}
	if service == "" {
		return a.Resource
	}
	return "//" + service + "/" + a.Resource
}

var serviceHost = regexp.MustCompile(`^[a-z0-9-]+[.]googleapis[.]com$`)

func analyze(c *http.Client, e Entry, scan ...bool) Report {
	p := e.ProtoPayload
	r := Report{InsertID: e.InsertID, Timestamp: e.Timestamp, Caller: p.AuthenticationInfo.PrincipalEmail, Service: p.ServiceName, Method: p.MethodName, Target: p.ResourceName, RequestTime: p.RequestMetadata.RequestAttributes.Time, Checks: []Result{}, Summary: "Inconclusive. No authorization checks recorded."}
	details := map[[2]string]Evidence{}
	cache := map[[2]string]string{}
	for _, a := range p.AuthorizationInfo {
		a.Resource = resolve(a, p.AuthorizationInfo)
		key := [2]string{a.Resource, a.Permission}
		if _, ok := cache[key]; !ok {
			var info Evidence
			cache[key] = evaluate(c, r, a, len(scan) > 0 && scan[0], &info)
			details[key] = info
		}
		x := Result{a.Resource, a.Permission, "UNKNOWN", cache[key], "Insufficient evidence", details[key]}
		if a.Granted != nil {
			if *a.Granted {
				x.Recorded = "GRANTED"
			} else {
				x.Recorded = "DENIED"
			}
			switch x.Evaluation {
			case "CAN_ACCESS", "CANNOT_ACCESS":
				if *a.Granted == (x.Evaluation == "CAN_ACCESS") {
					x.Finding = "Consistent"
				} else {
					x.Finding = "Mismatch"
				}
			}
		}
		r.Checks = append(r.Checks, x)
	}
	denied, mismatch, allGranted := false, false, len(r.Checks) > 0
	for _, x := range r.Checks {
		denied = denied || x.Recorded == "DENIED"
		mismatch = mismatch || x.Finding == "Mismatch"
		allGranted = allGranted && x.Evaluation == "CAN_ACCESS"
	}
	switch {
	case mismatch:
		r.Summary = "Recorded and evaluated access differ. Verify caller, condition context and policy history."
	case denied:
		r.Summary = "A denied check was recorded. Verify which checks the operation required."
	case allGranted:
		r.Summary = "Request denied despite all listed checks evaluating to CAN_ACCESS. Inspect service restrictions and missing checks."
	case len(r.Checks) > 0:
		r.Summary = "Inconclusive. Inspect incomplete checks and service-specific denial evidence."
	}
	return r
}

func run(o Options) error {
	if o.Inspect && !o.Live {
		return fmt.Errorf("--inspect-deny requires --evaluate")
	}
	if (o.File == "") == (o.Project == "") {
		return fmt.Errorf("choose exactly one of --file or --project")
	}
	if o.Format != "json" && o.Format != "text" {
		return fmt.Errorf("choose text or json")
	}
	var c *http.Client
	if o.Project != "" || o.Live {
		var err error
		c, err = google.DefaultClient(context.Background(), "https://www.googleapis.com/auth/cloud-platform")
		if err != nil {
			return err
		}
		c.Timeout = 30 * time.Second
	}
	entries, err := readEntries(c, o)
	if err != nil {
		return err
	}
	if !o.Live {
		c = nil
	}
	reports := []Report{}
	for _, e := range entries {
		if e.ProtoPayload.Status.Code != 7 || o.Principal != "" && o.Principal != e.ProtoPayload.AuthenticationInfo.PrincipalEmail {
			continue
		}
		reports = append(reports, analyze(c, e, o.Inspect))
	}
	if len(reports) == 0 {
		fmt.Fprintln(os.Stderr, "No matching code-7 entries visible. Check scope, retention and log availability.")
	}
	if o.Format == "json" {
		return json.NewEncoder(os.Stdout).Encode(reports)
	}
	for _, r := range reports {
		fmt.Printf("\nDENIED %q  id=%q  caller=%q\n%q %q target=%q requestTime=%q\n", r.Timestamp, r.InsertID, r.Caller, r.Service, r.Method, r.Target, r.RequestTime)
		for _, x := range r.Checks {
			fmt.Printf("  %q %q\n    recorded=%s evaluated=%q  %s\n", x.Permission, x.Resource, x.Recorded, x.Evaluation, x.Finding)
			if x.Evidence.Allow != "" || x.Evidence.Deny != "" {
				fmt.Printf("    allow=%q deny=%q\n", x.Evidence.Allow, x.Evidence.Deny)
			}
			for _, note := range x.Evidence.Findings {
				fmt.Printf("    %q\n", note)
			}
		}
		fmt.Println(r.Summary)
	}
	return nil
}

func main() {
	var o Options
	root := &cobra.Command{Use: "iam-detective", SilenceUsage: true}
	cmd := &cobra.Command{Use: "investigate", Short: "Compare recorded denials with optional current IAM evaluations", Args: cobra.NoArgs, RunE: func(*cobra.Command, []string) error { return run(o) }}
	f := cmd.Flags()
	f.StringVar(&o.File, "file", "", "JSON array of exported Cloud Logging entries")
	f.StringVar(&o.Project, "project", "", "read Cloud Logging for this project")
	f.StringVar(&o.Principal, "principal", "", "exact principal email")
	f.DurationVar(&o.Last, "last", time.Hour, "project lookback")
	f.BoolVar(&o.Live, "evaluate", false, "send supported checks to Policy Troubleshooter v3 using ADC")
	f.BoolVar(&o.Inspect, "inspect-deny", false, "read current IAM deny rules and check group membership via Cloud Identity")
	f.StringVar(&o.Format, "format", "text", "text or json")
	root.AddCommand(cmd)
	if root.Execute() != nil {
		os.Exit(1)
	}
}
