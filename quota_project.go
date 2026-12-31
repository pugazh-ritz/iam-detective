package main

import (
	"context"
	"encoding/json"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
	"net/http"
	"os"
)

type quotaTransport struct {
	base    http.RoundTripper
	project string
}

func (q quotaTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	req := r.Clone(r.Context())
	if req.URL.Scheme == "https" {
		switch req.URL.Hostname() {
		case "logging.googleapis.com", "policytroubleshooter.googleapis.com", "iam.googleapis.com", "cloudidentity.googleapis.com":
			req.Header.Set("X-Goog-User-Project", q.project)
		}
	}
	return q.base.RoundTrip(req)
}

func cloudClient(ctx context.Context) (*http.Client, error) {
	creds, err := google.FindDefaultCredentials(ctx, "https://www.googleapis.com/auth/cloud-platform")
	if err != nil {
		return nil, err
	}
	c := oauth2.NewClient(ctx, creds.TokenSource)
	project := os.Getenv("GOOGLE_CLOUD_QUOTA_PROJECT")
	if project == "" {
		var config struct {
			Project string `json:"quota_project_id"`
		}
		if json.Unmarshal(creds.JSON, &config) == nil {
			project = config.Project
		}
	}
	if project != "" {
		c.Transport = quotaTransport{c.Transport, project}
	}
	return c, nil
}
