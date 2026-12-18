package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/9uiLe/verlock/internal/attest"
	"github.com/9uiLe/verlock/internal/ghverify"
	"github.com/9uiLe/verlock/internal/github"
)

func cmdGHAVerify(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("gha-verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	repo := fs.String("repo", "", "GitHub repository owner/name")
	pr := fs.Int("pr", 0, "pull request number")
	sha := fs.String("sha", "", "commit SHA (40 or 64 lowercase hex), instead of --pr")
	bundleRef := fs.String("bundle-ref", "", "attestation ref (default: refs/verlock/pr-N or refs/verlock/sha-SHA)")
	api := fs.String("api", "https://api.github.com", "GitHub API base URL")
	nowFlag := fs.String("now", "", "RFC3339 clock override for tests; do not set this in CI")
	fs.Usage = func() {
		fmt.Fprint(stderr, `verlock gha-verify — verify a pull request from GitHub Actions

This command reads .verlock/policy.yaml and .verlock/trusted-keys.json from
the repository default branch, the changed-file list from the GitHub API,
and the attestation bundle from refs/verlock/... . It does not check out
the pull request and it does not run git hooks.

The GitHub token is read from VERLOCK_GITHUB_TOKEN or GITHUB_TOKEN.

Stdout is a Markdown job summary. Exit 0 is verified-pass,
verified-needs-human-review, or offline-verified. Exit 1 is
failed-verification, including a bundle that could not be fetched.
Exit 2 means the flags were wrong.

`)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fs.Usage()
		return 2
	}
	target, err := ghverify.ParseTarget(*repo, *pr, *sha)
	if err != nil {
		fmt.Fprintf(stderr, "verlock: %v\n", err)
		fs.Usage()
		return 2
	}
	if *bundleRef != "" {
		if _, err := ghverify.ParseBundleRef(*bundleRef); err != nil {
			fmt.Fprintf(stderr, "verlock: %v\n", err)
			return 2
		}
	}
	var now time.Time
	if *nowFlag != "" {
		t, err := time.Parse(time.RFC3339Nano, *nowFlag)
		if err != nil {
			fmt.Fprintln(stderr, "verlock: --now must be RFC3339")
			return 2
		}
		now = t
	}
	token := os.Getenv("VERLOCK_GITHUB_TOKEN")
	if token == "" {
		token = os.Getenv("GITHUB_TOKEN")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	res := ghverify.Run(ctx, &github.Client{BaseURL: *api, Token: token}, ghverify.Request{
		Target:    target,
		BundleRef: *bundleRef,
		Now:       now,
	})
	if _, err := io.WriteString(stdout, ghverify.Summary(res)); err != nil {
		fmt.Fprintf(stderr, "verlock: cannot write summary: %v\n", err)
		return 1
	}
	code := ghverify.MatchResult(res, ghaExit{})
	fmt.Fprintln(stderr, "verlock: "+ghaName(res))
	return code
}

type ghaExit struct{}

func (ghaExit) Verified(v ghverify.Verified) int {
	return attest.MatchVerdict(v.Verdict(), exitHandler{})
}
func (ghaExit) Unavailable(ghverify.Unavailable) int { return 1 }

func ghaName(res ghverify.Result) string {
	return ghverify.MatchResult(res, ghaNameHandler{})
}

type ghaNameHandler struct{}

func (ghaNameHandler) Verified(v ghverify.Verified) string {
	return attest.MatchVerdict(v.Verdict(), verdictName{})
}
func (ghaNameHandler) Unavailable(u ghverify.Unavailable) string {
	return "failed-verification " + u.Code()
}

type verdictName struct{}

func (verdictName) VerifiedPass(attest.VerifiedPass) string { return attest.VerdictPass }
func (verdictName) VerifiedNeedsHumanReview(attest.VerifiedNeedsHumanReview) string {
	return attest.VerdictReview
}
func (verdictName) FailedVerification(attest.FailedVerification) string {
	return attest.VerdictFailed
}
func (verdictName) OfflineVerified(attest.OfflineVerified) string { return attest.VerdictOffline }
