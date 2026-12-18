package cli

import (
	"flag"
	"fmt"
	"io"
	"strconv"

	"github.com/9uiLe/verlock/internal/cipolicy"
	"github.com/9uiLe/verlock/internal/policy"
)

func cmdCIPlan(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ci-plan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	event := fs.String("event", "", "pull_request, push, or workflow_dispatch")
	ref := fs.String("ref", "", "github.ref")
	sha := fs.String("sha", "", "commit SHA used for the sample")
	branch := fs.String("default-branch", "main", "repository default branch")
	percent := fs.Int("percent", 20, "sample percentage from 0 to 100")
	force := fs.String("force", "false", "true or false")
	changed := fs.String("changed", "", "changed-file list, one path per line or git diff --name-status")
	policyPath := fs.String("policy", "", "policy YAML whose sensitivePaths are unioned with this repo's list")
	fs.Usage = func() {
		fmt.Fprint(stderr, `verlock ci-plan — decide whether 9uiLe/verlock's spot check runs

This is the development sampler for this repository. It is not the
attestation verifier and adopter repositories are not required to run it.

Stdout is two lines: "true" or "false", then a reason token.
Exit 2 means the flags were wrong. A decision of false is exit 0.

`)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 || *event == "" {
		fs.Usage()
		return 2
	}
	forced, err := strconv.ParseBool(*force)
	if err != nil {
		fmt.Fprintln(stderr, "verlock: --force must be true or false")
		return 2
	}
	var paths []string
	if *changed != "" {
		body, err := readFile(*changed, 5<<20)
		if err != nil {
			fmt.Fprintf(stdout, "true\nchanged-unreadable\n")
			fmt.Fprintf(stderr, "verlock: %v\n", err)
			return 0
		}
		paths, err = policy.ParseChangedFiles(body)
		if err != nil {
			fmt.Fprintf(stdout, "true\nchanged-invalid\n")
			fmt.Fprintf(stderr, "verlock: %v\n", err)
			return 0
		}
	}
	var patterns []string
	if *policyPath != "" {
		body, err := readFile(*policyPath, 1<<20)
		if err != nil {
			fmt.Fprintf(stderr, "verlock: %v\n", err)
			patterns = nil
		} else if pol, err := policy.Parse(body); err != nil {
			fmt.Fprintf(stderr, "verlock: %v\n", err)
		} else {
			patterns = pol.SensitivePaths()
		}
	}
	decision := cipolicy.Decide(cipolicy.Input{
		Event:         *event,
		Ref:           *ref,
		SHA:           *sha,
		DefaultBranch: *branch,
		Percent:       *percent,
		Force:         forced,
		Changed:       paths,
		Patterns:      patterns,
	})
	word := "false"
	if decision.Run {
		word = "true"
	}
	if _, err := fmt.Fprintf(stdout, "%s\n%s\n", word, decision.Reason); err != nil {
		fmt.Fprintf(stderr, "verlock: %v\n", err)
		return 1
	}
	return 0
}
