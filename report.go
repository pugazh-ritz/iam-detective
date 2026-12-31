package main

import (
	"fmt"
	"io"
	"strings"
	"time"
)

func nextSteps(r Report) []string {
	var result []string
	seen := map[string]bool{}
	add := func(s string) {
		if !seen[s] {
			seen[s] = true
			result = append(result, s)
		}
	}
	if len(r.Checks) == 0 {
		add("Retrieve the full audit event and check service-specific error details.")
	}
	for _, x := range r.Checks {
		v := x.Evidence
		notes := strings.Join(v.Findings, " ")
		if x.Recorded == "UNKNOWN" {
			add("Check the original authorization entry for an omitted grant result.")
		}
		if x.Evaluation == "OFFLINE" {
			add("Use --diagnose to compare against current IAM policies.")
			continue
		}
		if strings.HasPrefix(x.Evaluation, "ERROR ") {
			add("Resolve the Troubleshooter error shown above before interpreting this check.")
			continue
		}
		if strings.HasPrefix(x.Evaluation, "SKIPPED") {
			add("Verify the caller email, permission and full resource name in the audit event.")
			continue
		}
		if x.Evaluation == "INCOMPLETE" {
			add("Check API response errors and visibility before interpreting the decision.")
		}
		if strings.Contains(v.Allow, "UNKNOWN") {
			add("Check direct and inherited allow bindings and any group grants for this caller.")
		}
		if strings.Contains(v.Deny, "UNKNOWN") || x.Evaluation == "UNKNOWN_INFO" {
			if len(v.Findings) == 0 {
				add("Use --diagnose to inspect visible deny policies and current exception groups.")
			} else {
				add("Verify coverage of project, folder and organization policies, including hidden ancestors.")
			}
		}
		if strings.Contains(notes, "HTTP 429") {
			add("Rate limited. Wait for quota recovery and retry one caller with --principal.")
		}
		if strings.Contains(notes, "HTTP 403") {
			add("Ask an authorized reviewer to verify the unreadable policy or scope listed above.")
		}
		if strings.Contains(notes, "permission match only") {
			add("Compare the listed rule targets, exceptions and conditions with the caller at event time. A permission match alone is inconclusive.")
		}
		if strings.Contains(notes, "membership: unknown") {
			add("Check the exception group's direct and nested membership with an authorized group viewer.")
		}
		if strings.Contains(notes, "after event") {
			add("Retrieve the policy version in force before the listed update.")
		}
		if strings.Contains(v.Allow+v.Deny+x.Evaluation, "CONDITIONAL") {
			add("Check request and resource attributes required by conditional bindings.")
		}
		if _, err := time.Parse(time.RFC3339Nano, r.RequestTime); err != nil {
			add("Request time unavailable. Verify time conditions against the original request.")
		}
		if x.Finding == "Mismatch" || x.Evaluation == "CAN_ACCESS" {
			add("Compare historical policy and membership changes, other required checks and service restrictions.")
		}
	}
	return result
}
func label(s string) string {
	s = strings.TrimPrefix(strings.TrimPrefix(s, "ALLOW_ACCESS_STATE_"), "DENY_ACCESS_STATE_")
	switch s {
	case "":
		return "unavailable"
	case "CAN_ACCESS":
		return "granted"
	case "CANNOT_ACCESS":
		return "denied"
	case "UNKNOWN_INFO":
		return "unknown (limited visibility)"
	case "UNKNOWN_CONDITIONAL":
		return "unknown (condition)"
	case "SKIPPED_MISSING_OR_UNSUPPORTED_TUPLE":
		return "skipped (incomplete or unsupported input)"
	}
	if strings.HasPrefix(s, "ERROR ") {
		return fmt.Sprintf("%q", s)
	}
	return strings.ToLower(strings.ReplaceAll(s, "_", " "))
}
func printReports(w io.Writer, reports []Report) {
	if len(reports) == 0 {
		return
	}
	fmt.Fprintf(w, "IAM Detective  |  %d denied requests\n", len(reports))
	for i, r := range reports {
		fmt.Fprintf(w, "\n[%d] %q  %q  ID %q\n    Caller  %q\n    Target  %q\n", i+1, r.Timestamp, r.Method, r.InsertID, r.Caller, r.Target)
		counts := map[[3]string]int{}
		for _, x := range r.Checks {
			counts[[3]string{x.Resource, x.Permission, x.Recorded}]++
		}
		for _, x := range r.Checks {
			k := [3]string{x.Resource, x.Permission, x.Recorded}
			n := counts[k]
			if n == 0 {
				continue
			}
			delete(counts, k)
			fmt.Fprintf(w, "    %q  %q", x.Permission, x.Resource)
			if n > 1 {
				fmt.Fprintf(w, "  (%d identical results)", n)
			}
			fmt.Fprintf(w, "\n    Recorded  %s    Current  %s\n", label(x.Recorded), label(x.Evaluation))
			if x.Evidence.Allow != "" || x.Evidence.Deny != "" {
				fmt.Fprintf(w, "    Allow     %s    Deny     %s\n", label(x.Evidence.Allow), label(x.Evidence.Deny))
			}
			for _, note := range x.Evidence.Findings {
				fmt.Fprintf(w, "      - %q\n", note)
			}
		}
		fmt.Fprintln(w, "    Assessment ", r.Summary)
		if len(r.NextSteps) > 0 {
			fmt.Fprintln(w, "    Next steps")
		}
		for _, step := range r.NextSteps {
			fmt.Fprintln(w, "      -", step)
		}
	}
}
