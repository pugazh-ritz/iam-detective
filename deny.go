package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

type explanation struct {
	OverallAccessState     string
	AccessTuple            struct{ PermissionFqdn string }
	AllowPolicyExplanation struct {
		AllowAccessState  string
		ExplainedPolicies []struct{ FullResourceName string }
	}
	DenyPolicyExplanation struct {
		DenyAccessState    string
		ExplainedResources []struct{ FullResourceName string }
	}
	Errors []json.RawMessage
}

type Evidence struct {
	ReadFailed  bool
	Allow, Deny string
	Findings    []string
}
type rule struct {
	DeniedPermissions, ExceptionPermissions, DeniedPrincipals, ExceptionPrincipals []string
	DenialCondition                                                                json.RawMessage
}
type policy struct {
	Name, UpdateTime string
	Rules            []struct{ DenyRule rule }
}

func read(c *http.Client, endpoint string, out any) error {
	res, err := c.Get(endpoint)
	if err != nil {
		return fmt.Errorf("request failed")
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return fmt.Errorf("HTTP %d", res.StatusCode)
	}
	return json.NewDecoder(res.Body).Decode(out)
}

var address = regexp.MustCompile(`^[a-zA-Z0-9._+%-]+@[a-zA-Z0-9.-]+$`)
var groupID = regexp.MustCompile(`^groups/[a-zA-Z0-9_-]+$`)

func membership(c *http.Client, group, email string) string {
	const base = "https://cloudidentity.googleapis.com/v1/"
	if !address.MatchString(group) || !address.MatchString(email) {
		return "unknown"
	}
	var lookup struct{ Name string }
	if read(c, base+"groups:lookup?groupKey.id="+url.QueryEscape(group), &lookup) != nil || !groupID.MatchString(lookup.Name) {
		return "unknown"
	}
	var result struct{ HasMembership *bool }
	q := url.QueryEscape("member_key_id == '" + email + "'")
	if read(c, base+lookup.Name+"/memberships:checkTransitiveMembership?query="+q, &result) != nil || result.HasMembership == nil {
		return "unknown"
	}
	if *result.HasMembership {
		return "member"
	}
	return "nonmember"
}

func matches(values []string, permission string) bool {
	for _, v := range values {
		if v == permission || strings.HasSuffix(v, ".*") && strings.HasPrefix(permission, strings.TrimSuffix(v, "*")) {
			return true
		}
	}
	return false
}

func principals(c *http.Client, ids []string, email string) string {
	var notes []string
	for _, id := range ids {
		switch {
		case id == "principalSet://goog/public:all":
			notes = append(notes, "all")
		case strings.HasPrefix(id, "principalSet://goog/group/"):
			group := strings.TrimPrefix(id, "principalSet://goog/group/")
			notes = append(notes, "group "+group+" (current transitive membership: "+membership(c, group, email)+")")
		case strings.HasPrefix(id, "principal://goog/subject/"), strings.HasPrefix(id, "principal://iam.googleapis.com/projects/-/serviceAccounts/"):
			if strings.EqualFold(id[strings.LastIndex(id, "/")+1:], email) {
				notes = append(notes, "caller")
			} else {
				notes = append(notes, "other or aliased identity")
			}
		default:
			notes = append(notes, "unresolved principal type")
		}
	}
	if len(notes) == 0 {
		return "none listed"
	}
	return strings.Join(notes, ", ")
}

func inspectRule(c *http.Client, p policy, r rule, permission, caller, event string) string {
	if !matches(r.DeniedPermissions, permission) || matches(r.ExceptionPermissions, permission) {
		return ""
	}
	note := p.Name + " permission match only. Targets: " + principals(c, r.DeniedPrincipals, caller) + ". Exceptions: " + principals(c, r.ExceptionPrincipals, caller)
	if len(r.DenialCondition) > 0 {
		note += ". Condition unevaluated"
	}
	updated, uerr := time.Parse(time.RFC3339Nano, p.UpdateTime)
	when, terr := time.Parse(time.RFC3339Nano, event)
	if uerr == nil {
		note += ". Updated " + p.UpdateTime
	}
	if uerr == nil && terr == nil && updated.After(when) {
		note += " (after event)"
	}
	return note
}

var scope = regexp.MustCompile(`^//cloudresourcemanager\.googleapis\.com/(projects|folders|organizations)/[a-zA-Z0-9_-]+$`)
var policyID = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)

func inspectScope(c *http.Client, resource, permission, caller, event string) ([]string, bool) {
	failed := false
	seen := map[string]bool{}
	base := "https://iam.googleapis.com/v2/policies/" + url.PathEscape(strings.TrimPrefix(resource, "//")) + "/denypolicies"
	next := base
	notes := []string{}
	for {
		var page struct {
			Policies      []policy
			NextPageToken string
		}
		if err := read(c, next, &page); err != nil {
			return append(notes, resource+" list incomplete: "+err.Error()), true
		}
		for _, item := range page.Policies {
			id := item.Name[strings.LastIndex(item.Name, "/")+1:]
			if !policyID.MatchString(id) {
				failed = true
				notes = append(notes, "Unrecognized policy ID")
				continue
			}
			var p policy
			if err := read(c, base+"/"+id, &p); err != nil {
				failed = true
				notes = append(notes, resource+"/"+id+" unreadable: "+err.Error())
				continue
			}
			for _, entry := range p.Rules {
				if msg := inspectRule(c, p, entry.DenyRule, permission, caller, event); msg != "" {
					notes = append(notes, msg)
				}
			}
		}
		if page.NextPageToken == "" {
			break
		}
		if seen[page.NextPageToken] {
			return append(notes, resource+" list incomplete: repeated page token"), true
		}
		seen[page.NextPageToken] = true
		next = base + "?pageToken=" + url.QueryEscape(page.NextPageToken)
	}
	if len(notes) == 0 {
		notes = append(notes, resource+" no permission match in returned rules")
	}
	return notes, failed
}

func inspect(c *http.Client, v explanation, r Report, failed *bool) []string {
	permission := v.AccessTuple.PermissionFqdn
	if permission == "" {
		return []string{"Missing canonical permission. Policy scan skipped."}
	}
	notes := []string{"Current policies only. Hidden ancestors and historical membership remain unverified."}
	seen := map[string]bool{}
	visit := func(name string) {
		if !scope.MatchString(name) || seen[name] {
			return
		}
		seen[name] = true
		messages, incomplete := inspectScope(c, name, permission, r.Caller, r.Timestamp)
		*failed = *failed || incomplete
		notes = append(notes, messages...)
	}
	for _, p := range v.AllowPolicyExplanation.ExplainedPolicies {
		visit(p.FullResourceName)
	}
	for _, p := range v.DenyPolicyExplanation.ExplainedResources {
		visit(p.FullResourceName)
	}
	if len(seen) == 0 {
		notes = append(notes, "No visible policy attachment points")
	}
	return notes
}
