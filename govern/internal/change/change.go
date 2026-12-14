// Package change states the change one governed step makes, as Decionis'
// `decionis.change_subject/1`. The intent carries it as `context.change`, so
// every decision about one job attempt groups into one Decionis change record,
// which Decionis seals and proves offline. Only GitHub Actions has a change
// surface today; any other runner states none.
package change

import (
	"strings"
	"unicode"
)

// Schema is the contract the subject is written in.
const Schema = "decionis.change_subject/1"

// Stated is what the workflow says about the change, beside the runner's facts.
type Stated struct {
	Environment string
	Service     string
	// Risk is low, medium, high or critical; anything else is dropped.
	Risk string
}

// Facts is what the runner knows about the run (a subset of host.Facts).
type Facts struct {
	System     string
	Repository string
	Actor      string
	RunID      string
	RunAttempt string
	Workflow   string
	Job        string
	RunURL     string
}

var risks = map[string]bool{"low": true, "medium": true, "high": true, "critical": true}

// Subject is the job attempt's subject, keyed
// `github:<repository>:<run id>:<run attempt>:<job>`; nil off GitHub Actions
// or without a repository and a run. Free text is stripped of control
// characters and trimmed, as Decionis signs it unchanged and refuses
// anything else.
func Subject(f Facts, stated Stated) map[string]any {
	if f.System != "github_actions" {
		return nil
	}
	repository := text(f.Repository, 256)
	runID := text(f.RunID, 128)
	if repository == "" || runID == "" {
		return nil
	}
	attempt := text(f.RunAttempt, 32)
	if attempt == "" {
		attempt = "1"
	}
	job := text(f.Job, 128)
	if job == "" {
		job = "job"
	}
	key := "github:" + repository + ":" + runID + ":" + attempt + ":" + job
	if runes := []rune(key); len(runes) > 512 {
		key = strings.TrimSpace(string(runes[:512]))
	}
	target := map[string]any{"system": "github", "scope": repository}
	if environment := text(stated.Environment, 64); environment != "" {
		target["environment"] = environment
	}
	if service := text(stated.Service, 128); service != "" {
		target["service"] = service
	}
	subject := map[string]any{
		"schema":     Schema,
		"surface":    "github_actions",
		"change_key": key,
		"target":     target,
	}
	if actor := text(f.Actor, 200); actor != "" {
		name := text(f.Workflow, 128)
		if name == "" {
			name = job
		}
		subject["requester"] = map[string]any{
			"kind":      "workflow",
			"id":        "github:" + actor,
			"namespace": "github",
			"workflow":  map[string]any{"name": name, "run_id": runID},
		}
	}
	if risk := strings.ToLower(strings.TrimSpace(stated.Risk)); risks[risk] {
		subject["risk"] = risk
	}
	if strings.HasPrefix(f.RunURL, "https://") && len(f.RunURL) <= 2048 && text(f.RunURL, 2048) == f.RunURL {
		subject["links"] = map[string]any{"run_url": f.RunURL}
	}
	return subject
}

// text is printable, trimmed and at most max characters; "" when nothing is left.
func text(value string, max int) string {
	cleaned := strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Cc, r) {
			return -1
		}
		return r
	}, value))
	if runes := []rune(cleaned); len(runes) > max {
		cleaned = strings.TrimSpace(string(runes[:max]))
	}
	return cleaned
}
