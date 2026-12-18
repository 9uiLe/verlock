package cli

import (
	"bytes"
	"strings"
	"testing"
)

func TestGHAVerifyRejectsMixedTarget(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := Main([]string{
		"gha-verify", "--repo", "acme/widget", "--pr", "1",
		"--sha", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
	}, &stdout, &stderr)
	if code != 2 {
		t.Fatalf("exit %d %s", code, stderr.String())
	}
}

func TestGHAVerifySummaryWhenGitHubIsUnreachable(t *testing.T) {
	t.Setenv("VERLOCK_GITHUB_TOKEN", "super-secret-token")
	t.Setenv("GITHUB_TOKEN", "")
	var stdout, stderr bytes.Buffer
	code := Main([]string{
		"gha-verify", "--repo", "acme/widget", "--pr", "4",
		"--api", "http://127.0.0.1:1",
	}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("exit %d\n%s\n%s", code, stdout.String(), stderr.String())
	}
	if !strings.Contains(stdout.String(), "failed-verification") {
		t.Fatal(stdout.String())
	}
	if strings.Contains(stdout.String(), "super-secret-token") || strings.Contains(stderr.String(), "super-secret-token") {
		t.Fatal("token leaked")
	}
	if !strings.Contains(stderr.String(), "failed-verification") {
		t.Fatal(stderr.String())
	}
}

func TestCIPlanSampleAndWorkflowCheckUsage(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := Main([]string{
		"ci-plan", "--event", "pull_request",
		"--sha", "0123456789abcdef0123456789abcdef00000014",
		"--percent", "20", "--force", "false",
	}, &stdout, &stderr)
	if code != 0 || stdout.String() != "false\nsample-skipped\n" {
		t.Fatalf("%d %q %s", code, stdout.String(), stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	code = Main([]string{"workflow-check", t.TempDir()}, &stdout, &stderr)
	if code != 0 || !strings.Contains(stdout.String(), "workflow check ok") {
		t.Fatalf("%d %s %s", code, stdout.String(), stderr.String())
	}
}
