package main

import (
	"fmt"
	"io"
	"strconv"
	"strings"
	"text/tabwriter"
)

func safeText(s string) string {
	if s == "" {
		return "-"
	}
	return strings.Trim(strconv.Quote(s), `"`)
}
func shortState(s string) string {
	switch s {
	case "":
		return "-"
	case "SKIPPED_MISSING_OR_UNSUPPORTED_TUPLE":
		return "skipped"
	}
	if strings.HasPrefix(s, "ERROR ") {
		return "error"
	}
	if strings.Contains(s, "UNKNOWN") {
		return "unknown"
	}
	return label(s)
}

func printSummary(w io.Writer, reports []Report) {
	if len(reports) == 0 {
		return
	}
	type row struct{ resource, caller, permission, recorded, allow, deny, overall string }
	counts := map[row]int{}
	var rows []row
	names := map[string]string{}
	var tips []string
	seen := map[string]bool{}
	add := func(s string) {
		if !seen[s] {
			tips = append(tips, s)
			seen[s] = true
		}
	}
	common := ""
	for _, r := range reports {
		name, _, _ := strings.Cut(r.Caller, "@")
		if prev, ok := names[name]; ok && prev != r.Caller {
			names[name] = "!"
		} else {
			names[name] = r.Caller
		}
		local := map[row]bool{}
		checks := r.Checks
		if len(checks) == 0 {
			checks = []Result{{Resource: r.Target, Evaluation: "NO_CHECKS"}}
			add("Inspect the original audit event for missing authorization details.")
		}
		for _, x := range checks {
			resource := strings.TrimPrefix(x.Resource, "//"+r.Service+"/")
			if resource == "" {
				resource = r.Target
			}
			k := row{resource, r.Caller, x.Permission, x.Recorded, x.Evidence.Allow, x.Evidence.Deny, x.Evaluation}
			if !local[k] {
				if counts[k] == 0 {
					rows = append(rows, k)
				}
				counts[k]++
				local[k] = true
			}
			if len(rows) == 1 {
				common = x.Permission
			} else if x.Permission != common {
				common = ""
			}
			notes := strings.Join(x.Evidence.Findings, " ")
			scope := strings.Split(resource, "/")
			where := resource
			if len(scope) > 1 && scope[0] == "projects" {
				where = scope[1]
			}
			where = safeText(where)
			if strings.Contains(notes, "HTTP 403") {
				add(where + " (403)  Ask an authorized reviewer to check unreadable policies.")
			}
			if strings.Contains(notes, "HTTP 429") {
				add(where + " (429)  Retry after quota recovery with --principal.")
			}
			if strings.Contains(notes, "permission match only") {
				add(where + "  Verify matching rule conditions and exceptions at event time.")
			}
			if strings.Contains(notes, "membership: unknown") {
				add("Verify direct and nested exception group membership.")
			}
			if strings.HasPrefix(x.Evaluation, "ERROR ") {
				add(safeText(x.Evaluation))
			}
			if x.Evaluation == "OFFLINE" {
				add("Use --diagnose for a live comparison.")
			}
			if x.Finding == "Mismatch" {
				add("Compare current policies with those in force at request time.")
			}
			if x.Evaluation == "UNKNOWN_INFO" && len(x.Evidence.Findings) == 0 {
				add("Verify inherited grants and deny rules with --diagnose.")
			}
		}
	}
	fmt.Fprintf(w, "\nIAM Detective   |   %d denied request", len(reports))
	if len(reports) != 1 {
		fmt.Fprint(w, "s")
	}
	if lookupStatus(reports) != nil {
		fmt.Fprint(w, "   |   Partial results")
	}
	fmt.Fprintln(w)
	if common != "" {
		fmt.Fprintln(w, "Permission     ", safeText(common))
	}
	service := ""
	for i, k := range rows {
		a, b, ok := strings.Cut(k.resource, "/services/")
		if !ok || !strings.HasPrefix(a, "projects/") || strings.Count(a, "/") != 1 || b == "" || (i > 0 && service != b) {
			service = ""
			break
		}
		service = b
	}
	if service != "" {
		fmt.Fprintln(w, "Service        ", safeText(service))
	}
	fmt.Fprintln(w)
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	if service != "" {
		fmt.Fprint(tw, "PROJECT")
	} else {
		fmt.Fprint(tw, "RESOURCE")
	}
	if common == "" {
		fmt.Fprint(tw, "\tPERMISSION")
	}
	fmt.Fprintln(tw, "\tCALLER\tCOUNT\tAUDIT\tALLOW\tDENY\tCURRENT")
	for _, k := range rows {
		resource := k.resource
		if service != "" {
			resource = strings.TrimPrefix(strings.TrimSuffix(resource, "/services/"+service), "projects/")
		}
		fmt.Fprint(tw, safeText(resource))
		if common == "" {
			fmt.Fprint(tw, "\t", safeText(k.permission))
		}
		name, _, _ := strings.Cut(k.caller, "@")
		if names[name] != k.caller || name == "" {
			name = k.caller
		}
		fmt.Fprintf(tw, "\t%s\t%d\t%s\t%s\t%s\t%s\n", safeText(name), counts[k], safeText(shortState(k.recorded)), safeText(shortState(k.allow)), safeText(shortState(k.deny)), safeText(shortState(k.overall)))
	}
	tw.Flush()
	if len(tips) == 0 {
		for _, r := range reports {
			add(r.Summary)
		}
	}
	fmt.Fprintln(w, "\nNext steps")
	for _, s := range tips {
		fmt.Fprintln(w, "  -", s)
	}
	fmt.Fprintln(w, "\nUse --verbose for event IDs, full identities and policy evidence.")
}
