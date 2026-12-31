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
	NextSteps                                                         []string
	InsertID, Timestamp, Caller, Service, Method, Target, RequestTime string
	Checks                                                            []Result
	Summary                                                           string
}
type Options struct {
	Limit                            int
	Resource                         string
	File, Project, Principal, Format string
	Last                             time.Duration
	Live, Inspect, Diagnose, Verbose bool
}

func post(c *http.Client, url string, body object, out any) error {
	return postWithWait(c, url, body, out, time.Sleep)
}
func postWithWait(c *http.Client, url string, body object, out any, wait func(time.Duration)) error {
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	for attempt := 0; ; attempt++ {
		resp, err := c.Post(url, "application/json", bytes.NewReader(b))
		if err != nil {
			return err
		}
		if resp.StatusCode == 200 {
			defer resp.Body.Close()
			return json.NewDecoder(resp.Body).Decode(out)
		}
		if resp.StatusCode == 403 {
			var problem struct {
				Error struct{ Details []struct{ Reason string } }
			}
			_ = json.NewDecoder(resp.Body).Decode(&problem)
			resp.Body.Close()
			for _, detail := range problem.Error.Details {
				switch detail.Reason {
				case "SERVICE_DISABLED":
					return fmt.Errorf("HTTP 403 SERVICE_DISABLED. Verify the ADC quota project and API availability there. Set GOOGLE_CLOUD_QUOTA_PROJECT to an authorized project")
				case "USER_PROJECT_DENIED":
					return fmt.Errorf("HTTP 403 USER_PROJECT_DENIED. Verify serviceusage.services.use on the selected quota project")
				}
			}
			return fmt.Errorf("HTTP 403. Verify the diagnostic caller and API access. This lookup failed independently of the recorded denial")
		}
		resp.Body.Close()
		if resp.StatusCode != 429 || url != "https://logging.googleapis.com/v2/entries:list" {
			return fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		if attempt >= 3 {
			return fmt.Errorf("HTTP 429 after 3 retries. Narrow --last or use --principal, --resource or --limit")
		}
		delay := []time.Duration{5 * time.Second, 15 * time.Second, 45 * time.Second}[attempt]
		h := resp.Header.Get("Retry-After")
		if d, err := time.ParseDuration(h + "s"); err == nil && d > delay {
			delay = d
		}
		if tm, err := http.ParseTime(h); err == nil && time.Until(tm) > delay {
			delay = time.Until(tm)
		}
		if delay > 90*time.Second {
			return fmt.Errorf("HTTP 429. Server requested a wait of %s. Retry later", delay)
		}
		fmt.Fprintf(os.Stderr, "Logging rate limited (HTTP 429). Retrying page in %s (%d/3)\n", delay, attempt+1)
		wait(delay)
	}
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
		if entries == nil {
			return nil, fmt.Errorf("expected JSON array, got null")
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
	if o.Resource != "" {
		filter += fmt.Sprintf(" AND protoPayload.resourceName=%q", o.Resource)
	}
	seen := map[string]bool{}
	body := object{"resourceNames": []string{"projects/" + o.Project}, "filter": filter, "orderBy": "timestamp desc", "pageSize": 1000}
	for {
		if o.Limit > 0 {
			body["pageSize"] = min(1000, o.Limit-len(entries))
		}
		var page struct {
			Entries       []Entry
			NextPageToken string
		}
		if err := post(c, "https://logging.googleapis.com/v2/entries:list", body, &page); err != nil {
			return nil, fmt.Errorf("logging query incomplete: %w", err)
		}
		entries = append(entries, page.Entries...)
		if o.Limit > 0 && len(entries) >= o.Limit {
			if page.NextPageToken != "" || len(entries) > o.Limit {
				fmt.Fprintln(os.Stderr, "Result limit reached. Older entries may exist.")
			}
			return entries[:o.Limit], nil
		}
		if page.NextPageToken == "" {
			return entries, nil
		}
		if seen[page.NextPageToken] {
			return nil, fmt.Errorf("logging query incomplete: repeated page token")
		}
		seen[page.NextPageToken] = true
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
		info.Findings = inspect(c, reply, r, &info.ReadFailed)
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
	case lookupStatus([]Report{r}) != nil:
		r.Summary = "Inconclusive. Some diagnostic lookups failed or returned partial results."
	case mismatch:
		r.Summary = "Recorded and evaluated access differ. Verify caller, condition context and policy history."
	case unknownDeny(r):
		r.Summary = "Inconclusive. Effective access could not be verified."
	case denied:
		r.Summary = "A denied check was recorded. Verify which checks the operation required."
	case allGranted:
		r.Summary = "Request denied despite all listed checks evaluating to CAN_ACCESS. Inspect service restrictions and missing checks."
	case len(r.Checks) > 0:
		r.Summary = "Inconclusive. Inspect incomplete checks and service-specific denial evidence."
	}
	r.NextSteps = nextSteps(r)
	return r
}

var partialResults = fmt.Errorf("one or more lookups failed or returned partial results; see report")

func lookupStatus(reports []Report) error {
	for _, r := range reports {
		for _, x := range r.Checks {
			if strings.HasPrefix(x.Evaluation, "ERROR ") || x.Evaluation == "INCOMPLETE" || x.Evidence.ReadFailed {
				return partialResults
			}
		}
	}
	return nil
}

func run(o Options) error {
	if o.Diagnose {
		o.Live = true
		o.Inspect = true
	}
	if o.Limit < 0 || o.File != "" && (o.Limit != 0 || o.Resource != "") {
		return fmt.Errorf("use --limit (nonnegative) and --resource with --project only")
	}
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
		c, err = cloudClient(context.Background())
		if err != nil {
			return err
		}
		c.Timeout = 30 * time.Second
		if o.Inspect {
			c.Transport = newScanTransport(c.Transport)
		}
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
		if err := json.NewEncoder(os.Stdout).Encode(reports); err != nil {
			return err
		}
		return lookupStatus(reports)
	}
	if o.Verbose {
		printReports(os.Stdout, reports)
	} else {
		printSummary(os.Stdout, reports)
	}
	return lookupStatus(reports)
}

var version = "dev"

func main() {
	var o Options
	root := &cobra.Command{Use: "iam-detective", Version: version, SilenceUsage: true, SilenceErrors: true}
	cmd := &cobra.Command{Use: "investigate", Short: "Compare recorded denials with optional current IAM evaluations", Args: cobra.NoArgs, RunE: func(*cobra.Command, []string) error { return run(o) }}
	f := cmd.Flags()
	f.IntVar(&o.Limit, "limit", 0, "maximum number of newest project entries (0 for all)")
	f.StringVar(&o.Resource, "resource", "", "exact audit resource name in project mode")
	f.StringVar(&o.File, "file", "", "JSON array of exported Cloud Logging entries")
	f.StringVar(&o.Project, "project", "", "read Cloud Logging for this project")
	f.StringVar(&o.Principal, "principal", "", "exact principal email")
	f.DurationVar(&o.Last, "last", time.Hour, "project lookback")
	f.BoolVar(&o.Diagnose, "diagnose", false, "evaluate access and investigate deny policies and current group exceptions, including unknown decisions")
	f.BoolVarP(&o.Verbose, "verbose", "v", false, "show per-event evidence and full identities")
	f.BoolVar(&o.Live, "evaluate", false, "send supported checks to Policy Troubleshooter v3 using ADC")
	f.BoolVar(&o.Inspect, "inspect-deny", false, "read current IAM deny rules and check group membership via Cloud Identity")
	f.StringVar(&o.Format, "format", "text", "text or json")
	root.AddCommand(cmd, doctorCommand())
	if root.Execute() != nil {
		os.Exit(1)
	}
}

func unknownDeny(r Report) bool {
	for _, x := range r.Checks {
		if strings.Contains(x.Evidence.Deny, "UNKNOWN") {
			return true
		}
	}
	return false
}
