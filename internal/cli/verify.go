package cli

import (
	"flag"
	"fmt"
	"io"
	"regexp"
	"time"

	"github.com/9uiLe/verlock/internal/attest"
	"github.com/9uiLe/verlock/internal/report"
)

func cmdVerify(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	bundle := fs.String("bundle", "", "directory containing attestation.json and artifacts/")
	policyPath := fs.String("policy", "", "path to .verlock/policy.yaml (use the base branch copy)")
	trustPath := fs.String("trust", "", "path to trusted-keys.json")
	expected := fs.String("expected-sha", "", "commit SHA the bundle must name")
	expectedBase := fs.String("expected-base", "", "base SHA the bundle must name")
	changed := fs.String("changed-files", "", "changed-file list; git diff --name-status or --name-status -z")
	format := fs.String("format", "text", "text, markdown, or json")
	nowFlag := fs.String("now", "", "RFC3339 clock override for tests; do not set this in CI")
	fs.Usage = func() {
		fmt.Fprint(stderr, `verlock verify — verify a signed bundle offline

The policy and trust file should be the copies from the protected base
branch, not the pull request. This command does not query GitHub.

`)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 || *bundle == "" || *policyPath == "" || *trustPath == "" {
		fs.Usage()
		return 2
	}
	switch *format {
	case "text", "markdown", "json":
	default:
		fmt.Fprintln(stderr, "format must be text, markdown, or json")
		return 2
	}
	if *expected != "" && !shaRE.MatchString(*expected) {
		fmt.Fprintln(stderr, "expected-sha must be 64 lowercase hex characters")
		return 2
	}
	if *expectedBase != "" && !shaRE.MatchString(*expectedBase) {
		fmt.Fprintln(stderr, "expected-base must be 64 lowercase hex characters")
		return 2
	}
	var now time.Time
	if *nowFlag != "" {
		t, err := time.Parse(time.RFC3339Nano, *nowFlag)
		if err != nil {
			fmt.Fprintln(stderr, "--now must be RFC3339")
			return 2
		}
		now = t
	}
	opt := attest.Options{
		BundleDir:      *bundle,
		PolicyPath:     *policyPath,
		TrustPath:      *trustPath,
		ExpectedCommit: *expected,
		ExpectedBase:   *expectedBase,
		Now:            now,
	}
	if *changed != "" {
		b, err := readFile(*changed, 5<<20)
		if err != nil {
			fmt.Fprintf(stderr, "verlock: cannot read changed files: %v\n", err)
			return 2
		}
		opt.Changed = b
		opt.HasChanged = true
	}
	verdict := attest.Verify(opt)
	if err := writeReport(*format, verdict, stdout); err != nil {
		fmt.Fprintf(stderr, "verlock: cannot write report: %v\n", err)
		return 1
	}
	code := attest.MatchVerdict(verdict, exitHandler{})
	if code == 0 {
		fmt.Fprintln(stderr, "verlock: pass")
		return 0
	}
	fmt.Fprintln(stderr, "verlock: fail")
	return code
}

type exitHandler struct{}

func (exitHandler) VerifiedPass(attest.VerifiedPass) int                         { return 0 }
func (exitHandler) VerifiedNeedsHumanReview(attest.VerifiedNeedsHumanReview) int { return 0 }
func (exitHandler) OfflineVerified(attest.OfflineVerified) int                   { return 0 }
func (exitHandler) FailedVerification(attest.FailedVerification) int             { return 1 }

func writeReport(format string, verdict attest.Verdict, stdout io.Writer) error {
	switch format {
	case "json":
		b, err := report.JSON(verdict)
		if err != nil {
			return err
		}
		_, err = stdout.Write(b)
		return err
	case "markdown":
		_, err := io.WriteString(stdout, report.Markdown(verdict))
		return err
	default:
		_, err := io.WriteString(stdout, report.Text(verdict))
		return err
	}
}

var shaRE = regexp.MustCompile(`^[0-9a-f]{64}$`)
