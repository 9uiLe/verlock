// Package cipolicy decides when 9uiLe/verlock's own spot-check workflow
// runs the full suite. It is not the attestation verdict. Adopter
// repositories are not required to use it.
package cipolicy

import (
	"strconv"

	"github.com/9uiLe/verlock/internal/commitsha"
	"github.com/9uiLe/verlock/internal/policy"
)

// RepoSensitivePaths are the patterns .verlock/policy.yaml must list for
// this repository. The spot-check unions them with the policy it is given
// so a narrowed policy file cannot hide a toolchain or workflow diff.
var RepoSensitivePaths = []string{
	".verlock/**",
	".github/**",
	"flake.nix",
	"flake.lock",
	"go.mod",
	"go.sum",
	"macos/**",
}

// Input is the event context the workflow passes in environment variables.
type Input struct {
	Event         string
	Ref           string
	SHA           string
	DefaultBranch string
	Percent       int
	Force         bool
	Changed       []string
	Patterns      []string
}

// Decision is whether the full spot check runs, and a short reason token.
type Decision struct {
	Run    bool
	Reason string
}

// Decide selects a full run for a forced dispatch, a release tag, a push
// to the default branch, a sensitive-path diff, or a deterministic sample
// of the commit SHA. An unknown event or an unreadable sample runs the check.
func Decide(in Input) Decision {
	switch in.Event {
	case "pull_request", "push", "workflow_dispatch":
	default:
		return Decision{true, "unknown-event"}
	}
	if in.Force {
		return Decision{true, "forced"}
	}
	if in.Event == "push" && isTag(in.Ref) {
		return Decision{true, "release-tag"}
	}
	branch := in.DefaultBranch
	if branch == "" {
		branch = "main"
	}
	if in.Event == "push" && in.Ref == "refs/heads/"+branch {
		return Decision{true, "default-branch"}
	}
	patterns := union(RepoSensitivePaths, in.Patterns)
	if sensitive(in.Changed, patterns) {
		return Decision{true, "sensitive-path"}
	}
	if in.Percent > 100 || in.Percent < 0 {
		return Decision{true, "percent-invalid"}
	}
	if in.Percent >= 100 {
		return Decision{true, "sample"}
	}
	if in.Percent == 0 {
		return Decision{false, "sample-skipped"}
	}
	if selected(in.SHA, in.Percent) {
		return Decision{true, "sample"}
	}
	return Decision{false, "sample-skipped"}
}

func isTag(ref string) bool {
	return len(ref) > len("refs/tags/") && ref[:len("refs/tags/")] == "refs/tags/"
}

func union(a, b []string) []string {
	out := append([]string{}, a...)
	seen := map[string]struct{}{}
	for _, p := range out {
		seen[p] = struct{}{}
	}
	for _, p := range b {
		if _, ok := seen[p]; ok {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	return out
}

func sensitive(paths, patterns []string) bool {
	for _, path := range paths {
		for _, g := range patterns {
			ok, err := policy.Match(g, path)
			if err != nil || ok {
				return true
			}
		}
	}
	return false
}

// selected is true when the last eight hex digits of sha, mod 100, are
// below percent. An illegal SHA runs the check.
func selected(sha string, percent int) bool {
	if !commitsha.Valid(sha) || len(sha) < 8 {
		return true
	}
	n, err := strconv.ParseUint(sha[len(sha)-8:], 16, 32)
	if err != nil {
		return true
	}
	return int(n%100) < percent
}
