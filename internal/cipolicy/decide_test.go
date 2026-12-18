package cipolicy

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/9uiLe/verlock/internal/policy"
)

func TestDecideMatrix(t *testing.T) {
	const shaHit = "0123456789abcdef0123456789abcdef00000013"
	const shaMiss = "0123456789abcdef0123456789abcdef00000014"
	cases := []struct {
		name string
		in   Input
		run  bool
		why  string
	}{
		{"force", Input{Event: "workflow_dispatch", Force: true, Percent: 20, SHA: shaMiss}, true, "forced"},
		{"tag", Input{Event: "push", Ref: "refs/tags/v1.2.3", Percent: 20, SHA: shaMiss}, true, "release-tag"},
		{"main", Input{Event: "push", Ref: "refs/heads/main", DefaultBranch: "main", Percent: 20, SHA: shaMiss}, true, "default-branch"},
		{"sensitive", Input{Event: "pull_request", Percent: 20, SHA: shaMiss, Changed: []string{"docs/a.md", "flake.nix"}}, true, "sensitive-path"},
		{"macos", Input{Event: "pull_request", Percent: 20, SHA: shaMiss, Changed: []string{"macos/verlock-se-signer/main.swift"}}, true, "sensitive-path"},
		{"sample hit", Input{Event: "pull_request", Percent: 20, SHA: shaHit, Changed: []string{"docs/a.md"}}, true, "sample"},
		{"sample miss", Input{Event: "pull_request", Percent: 20, SHA: shaMiss, Changed: []string{"docs/a.md"}}, false, "sample-skipped"},
		{"dispatch samples when not forced", Input{Event: "workflow_dispatch", Percent: 20, SHA: shaMiss}, false, "sample-skipped"},
		{"unknown event", Input{Event: "schedule", Percent: 20, SHA: shaMiss}, true, "unknown-event"},
		{"bad sha runs", Input{Event: "pull_request", Percent: 20, SHA: "nope"}, true, "sample"},
		{"narrow policy cannot hide github", Input{Event: "pull_request", Percent: 0, SHA: shaMiss, Changed: []string{".github/workflows/ci.yml"}, Patterns: []string{"README.md"}}, true, "sensitive-path"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Decide(tc.in)
			if got.Run != tc.run || got.Reason != tc.why {
				t.Fatalf("%+v", got)
			}
		})
	}
}

func TestPolicyListsRepoSensitivePaths(t *testing.T) {
	root := moduleRoot(t)
	body, err := os.ReadFile(filepath.Join(root, ".verlock", "policy.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	pol, err := policy.Parse(body)
	if err != nil {
		t.Fatal(err)
	}
	got := pol.SensitivePaths()
	if len(got) != len(RepoSensitivePaths) {
		t.Fatalf("%v", got)
	}
	for i := range got {
		if got[i] != RepoSensitivePaths[i] {
			t.Fatalf("%v", got)
		}
	}
	if pol.FailOnEmptyMatch() {
		t.Fatal("docs-only pulls should not be an empty-match failure; sensitive paths still require review")
	}
}

func moduleRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found")
		}
		dir = parent
	}
}
