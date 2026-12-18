package cli

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/9uiLe/verlock/internal/attest"
	"github.com/9uiLe/verlock/internal/jsonstrict"
	"github.com/9uiLe/verlock/internal/keys"
	"github.com/9uiLe/verlock/internal/policy"
)

type runFile struct {
	CommitSHA  string     `json:"commitSHA"`
	BaseSHA    string     `json:"baseSHA"`
	StartedAt  string     `json:"startedAt"`
	FinishedAt string     `json:"finishedAt"`
	Checks     []runCheck `json:"checks"`
}

type runCheck struct {
	ID          string `json:"id"`
	Termination string `json:"termination"`
	ExitCode    int    `json:"exitCode"`
	StartedAt   string `json:"startedAt"`
	FinishedAt  string `json:"finishedAt"`
	Stdout      string `json:"stdout"`
	Stderr      string `json:"stderr"`
	Report      string `json:"report,omitempty"`
}

func cmdSign(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("sign", flag.ContinueOnError)
	fs.SetOutput(stderr)
	keyPath := fs.String("key", "", "test private key file")
	policyPath := fs.String("policy", "", "policy YAML")
	runPath := fs.String("run", "", "run record JSON")
	out := fs.String("out", "", "bundle directory to create")
	changed := fs.String("changed-files", "", "optional changed-file list; when set, the run must match the resolved checks")
	fs.Usage = func() {
		fmt.Fprint(stderr, `verlock sign — package artifacts and sign them with a TEST software key

sign does not run the checks. It records the termination, exit code, and
files in the run record. It is a fixture tool, not the Mac runner.

`)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 || *keyPath == "" || *policyPath == "" || *runPath == "" || *out == "" {
		fs.Usage()
		return 2
	}
	keyBytes, err := readFile(*keyPath, 1<<20)
	if err != nil {
		fmt.Fprintf(stderr, "verlock: cannot read key: %v\n", err)
		return 1
	}
	signer, err := keys.ParseTestPrivateKey(keyBytes)
	if err != nil {
		fmt.Fprintf(stderr, "verlock: %v\n", err)
		return 1
	}
	polBytes, err := readFile(*policyPath, 1<<20)
	if err != nil {
		fmt.Fprintf(stderr, "verlock: cannot read policy: %v\n", err)
		return 1
	}
	pol, err := policy.Parse(polBytes)
	if err != nil {
		fmt.Fprintf(stderr, "verlock: %v\n", err)
		return 1
	}
	runBytes, err := readFile(*runPath, 1<<20)
	if err != nil {
		fmt.Fprintf(stderr, "verlock: cannot read run record: %v\n", err)
		return 1
	}
	var run runFile
	if err := jsonstrict.Unmarshal(runBytes, &run); err != nil {
		fmt.Fprintf(stderr, "verlock: run record is not strict JSON: %v\n", err)
		return 1
	}
	started, err := time.Parse(time.RFC3339Nano, run.StartedAt)
	if err != nil {
		fmt.Fprintln(stderr, "verlock: run startedAt must be RFC3339")
		return 1
	}
	finished, err := time.Parse(time.RFC3339Nano, run.FinishedAt)
	if err != nil {
		fmt.Fprintln(stderr, "verlock: run finishedAt must be RFC3339")
		return 1
	}
	obs, err := observations(run, filepath.Dir(*runPath))
	if err != nil {
		fmt.Fprintf(stderr, "verlock: %v\n", err)
		return 1
	}
	if *changed != "" {
		changedBytes, err := readFile(*changed, 5<<20)
		if err != nil {
			fmt.Fprintf(stderr, "verlock: cannot read changed files: %v\n", err)
			return 1
		}
		paths, err := policy.ParseChangedFiles(changedBytes)
		if err != nil {
			fmt.Fprintf(stderr, "verlock: %v\n", err)
			return 1
		}
		res, err := pol.Resolve(paths)
		if err != nil {
			fmt.Fprintf(stderr, "verlock: %v\n", err)
			return 1
		}
		obs, err = orderObservations(res.Checks, obs)
		if err != nil {
			fmt.Fprintf(stderr, "verlock: %v\n", err)
			return 1
		}
	}
	st, files, err := attest.Build(attest.SignInput{
		Policy:       pol,
		CommitSHA:    run.CommitSHA,
		BaseSHA:      run.BaseSHA,
		StartedAt:    started,
		FinishedAt:   finished,
		Observations: obs,
	})
	if err != nil {
		fmt.Fprintf(stderr, "verlock: %v\n", err)
		return 1
	}
	env, _, err := attest.SignStatement(st, signer)
	if err != nil {
		fmt.Fprintf(stderr, "verlock: %v\n", err)
		return 1
	}
	if err := os.MkdirAll(*out, 0o755); err != nil {
		fmt.Fprintf(stderr, "verlock: %v\n", err)
		return 1
	}
	if err := attest.WriteBundle(*out, env, files); err != nil {
		fmt.Fprintf(stderr, "verlock: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "signed a TEST bundle (not a Secure Enclave signature)\n  bundle: %s\n  keyid: %s\n  expires: %s\n",
		*out, signer.KeyID(), st.Predicate.Timestamps.ExpiresAt)
	return 0
}

func observations(run runFile, base string) ([]attest.Observation, error) {
	if len(run.Checks) > 256 {
		return nil, fmt.Errorf("too many checks")
	}
	out := make([]attest.Observation, 0, len(run.Checks))
	seen := map[string]struct{}{}
	for _, chk := range run.Checks {
		if _, dup := seen[chk.ID]; dup {
			return nil, fmt.Errorf("duplicate check %s", chk.ID)
		}
		seen[chk.ID] = struct{}{}
		started, err := time.Parse(time.RFC3339Nano, chk.StartedAt)
		if err != nil {
			return nil, fmt.Errorf("check %s startedAt must be RFC3339", chk.ID)
		}
		finished, err := time.Parse(time.RFC3339Nano, chk.FinishedAt)
		if err != nil {
			return nil, fmt.Errorf("check %s finishedAt must be RFC3339", chk.ID)
		}
		stdout, err := readNamed(base, chk.Stdout)
		if err != nil {
			return nil, fmt.Errorf("check %s stdout: %w", chk.ID, err)
		}
		stderr, err := readNamed(base, chk.Stderr)
		if err != nil {
			return nil, fmt.Errorf("check %s stderr: %w", chk.ID, err)
		}
		obs := attest.Observation{
			ID:          chk.ID,
			Termination: chk.Termination,
			ExitCode:    chk.ExitCode,
			StartedAt:   started,
			FinishedAt:  finished,
			Stdout:      stdout,
			Stderr:      stderr,
		}
		if chk.Report != "" {
			body, err := readNamed(base, chk.Report)
			if err != nil {
				return nil, fmt.Errorf("check %s report: %w", chk.ID, err)
			}
			obs.Report = body
			obs.HasReport = true
		}
		out = append(out, obs)
	}
	return out, nil
}

func orderObservations(want []policy.Check, got []attest.Observation) ([]attest.Observation, error) {
	byID := map[string]attest.Observation{}
	for _, obs := range got {
		byID[obs.ID] = obs
	}
	if len(byID) != len(got) || len(got) != len(want) {
		return nil, fmt.Errorf("run checks do not match the resolved policy set")
	}
	out := make([]attest.Observation, 0, len(want))
	for _, chk := range want {
		obs, ok := byID[chk.QualifiedID]
		if !ok {
			return nil, fmt.Errorf("run is missing check %s", chk.QualifiedID)
		}
		out = append(out, obs)
	}
	return out, nil
}

func readNamed(base, name string) ([]byte, error) {
	if name == "" || strings.Contains(name, "\x00") {
		return nil, fmt.Errorf("path is empty")
	}
	var path string
	if filepath.IsAbs(name) {
		path = filepath.Clean(name)
	} else {
		path = filepath.Join(base, name)
		rel, err := filepath.Rel(base, path)
		if err != nil || !filepath.IsLocal(rel) {
			return nil, fmt.Errorf("path escapes the run directory")
		}
	}
	b, err := attest.ReadRegularLimited(path, attest.MaxArtifactBytes)
	if err != nil {
		return nil, err
	}
	return b, nil
}

func readFile(path string, max int64) ([]byte, error) {
	// Policy, trust, and changed-file inputs are paths the operator passed.
	// They may be symlinks. Bundle artifacts and run-record files use
	// ReadRegularLimited, which rejects symlinks.
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file")
	}
	if st.Size() > max {
		return nil, fmt.Errorf("file exceeds the size limit")
	}
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("file exceeds the size limit")
	}
	return b, nil
}
