package runner

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"time"

	"github.com/9uiLe/verlock/internal/attempt"
	"github.com/9uiLe/verlock/internal/attest"
	"github.com/9uiLe/verlock/internal/github"
	"github.com/9uiLe/verlock/internal/ledger"
	"github.com/9uiLe/verlock/internal/policy"
	"github.com/9uiLe/verlock/internal/publish"
	"github.com/9uiLe/verlock/internal/seatbelt"
	"github.com/9uiLe/verlock/internal/signer"
)

// Config is one local run. Commands come from the fetched policy.
type Config struct {
	Repo          string
	PR            int
	SHA           string
	Home          string
	RealHome      string
	OutDir        string
	API           string
	Token         string
	HTTP          *http.Client
	Signer        signer.Signer
	Seatbelt      string
	DeveloperDir  string
	PathEnv       string
	User          string
	PublishRef    string
	PublishRemote string
	GitBinary     string
	SocketPath    string
}

// Result is a finished local run. BundlePath is set when a bundle was written.
type Result struct {
	BundlePath string
	CommitSHA  string
	BaseSHA    string
	KeyID      string
	Outcome    string
	Attempts   attempt.Log
}

// Run fetches the target from GitHub, executes the resolved policy commands,
// and writes a signed bundle.
func Run(ctx context.Context, cfg Config) (Result, error) {
	if cfg.Signer == nil {
		return Result{}, errors.New("missing signer")
	}
	if cfg.PR > 0 && cfg.SHA != "" || cfg.PR == 0 && cfg.SHA == "" {
		return Result{}, errors.New("set exactly one of pull request or sha")
	}
	if err := prepareHome(cfg.Home); err != nil {
		return Result{}, err
	}
	if cfg.RealHome == "" {
		cfg.RealHome = cfg.Home
	}
	if cfg.SocketPath == "" {
		cfg.SocketPath = filepath.Join(cfg.Home, "verlock.sock")
	}
	client := &github.Client{BaseURL: cfg.API, Token: cfg.Token, HTTP: cfg.HTTP}
	work, err := newWorkDir(cfg.Home)
	if err != nil {
		return Result{}, err
	}
	defer os.RemoveAll(work)

	source, fetchErr := fetchSource(ctx, client, cfg.Repo, cfg.PR, cfg.SHA, work)
	if fetchErr != nil {
		_ = noteError(cfg, "", fetchErr)
		return Result{}, fetchErr
	}
	res, err := source.Policy().Resolve(source.Changed())
	if err != nil {
		_ = noteError(cfg, source.Head(), err)
		return Result{}, err
	}
	log, err := ledger.Begin(ledgerPath(cfg), attemptMeta(cfg, source.Head()))
	if err != nil {
		return Result{}, err
	}
	n := log.History[len(log.History)-1].N
	seatbeltPath, err := maybeSeatbelt(cfg, work)
	if err != nil {
		finished, ferr := ledger.Finish(ledgerPath(cfg), n, attempt.OutcomeError, clipErr(err), attest.FormatTime(time.Now().UTC()))
		if ferr == nil {
			return Result{CommitSHA: source.Head(), BaseSHA: source.Base(), Attempts: finished, Outcome: attempt.OutcomeError}, err
		}
		return Result{}, err
	}
	env, err := Environment(EnvSpec{
		Path:         cfg.PathEnv,
		Home:         filepath.Join(work, "home"),
		RealHome:     cfg.RealHome,
		GradleHome:   filepath.Join(work, "gradle"),
		Tmp:          filepath.Join(work, "tmp"),
		DeveloperDir: cfg.DeveloperDir,
		User:         cfg.User,
	})
	if err != nil {
		_, _ = ledger.Finish(ledgerPath(cfg), n, attempt.OutcomeError, clipErr(err), attest.FormatTime(time.Now().UTC()))
		return Result{}, err
	}
	started, finished, obs, outcome, err := executeChecks(ctx, source, res.Checks, env, seatbeltPath)
	if err != nil {
		_, _ = ledger.Finish(ledgerPath(cfg), n, attempt.OutcomeError, clipErr(err), attest.FormatTime(time.Now().UTC()))
		return Result{}, err
	}
	if outcome != attempt.OutcomePassed && outcome != attempt.OutcomeFailed {
		outcome = attempt.OutcomeError
	}
	final, err := ledger.Finish(ledgerPath(cfg), n, outcome, outcome, attest.FormatTime(finished))
	if err != nil {
		return Result{}, err
	}
	proof, err := newExecution(source, started, finished, obs, &final, outcome)
	if err != nil {
		return Result{CommitSHA: source.Head(), BaseSHA: source.Base(), Attempts: final, Outcome: outcome}, err
	}
	st, files, envl, err := Assemble(ctx, proof, cfg.Signer)
	if err != nil {
		return Result{CommitSHA: source.Head(), BaseSHA: source.Base(), Attempts: final, Outcome: outcome}, err
	}
	out := cfg.OutDir
	if out == "" {
		out = defaultBundle(cfg, source.Head())
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		return Result{}, err
	}
	if err := attest.WriteBundle(out, envl, files); err != nil {
		return Result{}, err
	}
	result := Result{
		BundlePath: out,
		CommitSHA:  source.Head(),
		BaseSHA:    source.Base(),
		KeyID:      cfg.Signer.KeyID(),
		Outcome:    outcome,
		Attempts:   final,
	}
	_ = st
	if cfg.PublishRef != "" {
		remote := cfg.PublishRemote
		if remote == "" {
			remote = "https://github.com/" + cfg.Repo + ".git"
		}
		if err := publish.GitRef(ctx, publish.Options{
			Git:    cfg.GitBinary,
			Remote: remote,
			Ref:    cfg.PublishRef,
			Dir:    out,
			Token:  cfg.Token,
		}); err != nil {
			return result, err
		}
	}
	return result, nil
}

func attemptMeta(cfg Config, sha string) ledger.Meta {
	scope := attempt.ScopeSHA
	if cfg.PR > 0 {
		scope = attempt.ScopePR
	}
	return ledger.Meta{
		Scope:     scope,
		Repo:      cfg.Repo,
		PR:        cfg.PR,
		CommitSHA: sha,
		StartedAt: attest.FormatTime(time.Now().UTC()),
	}
}

func ledgerPath(cfg Config) string {
	owner, name, err := github.ParseRepo(cfg.Repo)
	if err != nil {
		return filepath.Join(cfg.Home, "ledger", "invalid.json")
	}
	if cfg.PR > 0 {
		return filepath.Join(cfg.Home, "ledger", "pr", owner, name, strconv.Itoa(cfg.PR)+".json")
	}
	return filepath.Join(cfg.Home, "ledger", "sha", owner, name, cfg.SHA+".json")
}

func defaultBundle(cfg Config, head string) string {
	owner, name, err := github.ParseRepo(cfg.Repo)
	if err != nil {
		return filepath.Join(cfg.Home, "bundles", "invalid")
	}
	if cfg.PR > 0 {
		return filepath.Join(cfg.Home, "bundles", owner, name, "pr-"+strconv.Itoa(cfg.PR), head)
	}
	return filepath.Join(cfg.Home, "bundles", owner, name, "sha", head)
}

func noteError(cfg Config, sha string, cause error) error {
	if sha == "" {
		sha = cfg.SHA
	}
	log, err := ledger.Begin(ledgerPath(cfg), attemptMeta(cfg, sha))
	if err != nil {
		return err
	}
	n := log.History[len(log.History)-1].N
	_, err = ledger.Finish(ledgerPath(cfg), n, attempt.OutcomeError, clipErr(cause), attest.FormatTime(time.Now().UTC()))
	return err
}

func clipErr(err error) string {
	if err == nil {
		return ""
	}
	s := err.Error()
	if len(s) > 200 {
		return s[:200]
	}
	return s
}

func maybeSeatbelt(cfg Config, work string) (string, error) {
	on, err := seatbeltEnabled(cfg.Seatbelt)
	if err != nil || !on {
		return "", err
	}
	profile, err := seatbelt.Generate(seatbelt.KindTest, seatbelt.Paths{
		Home:        cfg.RealHome,
		VerlockHome: cfg.Home,
		Socket:      cfg.SocketPath,
	})
	if err != nil {
		return "", err
	}
	path := filepath.Join(work, "test.sbpl")
	if err := os.WriteFile(path, []byte(profile), 0o644); err != nil {
		return "", err
	}
	return path, nil
}

func seatbeltEnabled(mode string) (bool, error) {
	switch mode {
	case "", "auto":
		if runtime.GOOS != "darwin" {
			return false, nil
		}
		_, err := exec.LookPath("sandbox-exec")
		return err == nil, nil
	case "off":
		return false, nil
	case "on":
		if runtime.GOOS != "darwin" {
			return false, errors.New("seatbelt requires macOS sandbox-exec")
		}
		if _, err := exec.LookPath("sandbox-exec"); err != nil {
			return false, errors.New("sandbox-exec was not found")
		}
		return true, nil
	default:
		return false, errors.New("seatbelt must be auto, on, or off")
	}
}

// ResolvedChecks exposes policy resolution for tests that already hold a proof.
func ResolvedChecks(source FetchedSourceProof) (policy.Resolution, error) {
	if !source.Issued() {
		return policy.Resolution{}, errors.New("source proof was not issued")
	}
	return source.Policy().Resolve(source.Changed())
}

// FormatRun is a small helper so callers can print a one-line result.
func FormatRun(r Result) string {
	return fmt.Sprintf("bundle %s commit %s outcome %s", r.BundlePath, r.CommitSHA, r.Outcome)
}
