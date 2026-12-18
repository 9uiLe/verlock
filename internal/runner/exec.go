package runner

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/9uiLe/verlock/internal/adapters"
	"github.com/9uiLe/verlock/internal/attest"
	"github.com/9uiLe/verlock/internal/outcome"
	"github.com/9uiLe/verlock/internal/policy"
)

const maxCapture = attest.MaxArtifactBytes

type checkRun struct {
	obs attest.Observation
}

func executeChecks(ctx context.Context, source FetchedSourceProof, checks []policy.Check, env []string, seatbeltProfile string) (time.Time, time.Time, []attest.Observation, string, error) {
	if !source.Issued() {
		return time.Time{}, time.Time{}, nil, "", errors.New("execution requires a fetched source proof")
	}
	obs := make([]attest.Observation, 0, len(checks))
	for _, chk := range checks {
		one, err := executeCheck(ctx, source.Root(), chk, env, seatbeltProfile)
		if err != nil {
			return time.Time{}, time.Time{}, nil, "", err
		}
		obs = append(obs, one)
	}
	start, finish := window(obs)
	return start, finish, obs, localOutcome(source.Policy(), obs), nil
}

func window(obs []attest.Observation) (time.Time, time.Time) {
	now := time.Now().UTC().Truncate(time.Second)
	if len(obs) == 0 {
		return now, now.Add(time.Second)
	}
	start := obs[0].StartedAt
	finish := obs[0].FinishedAt
	for _, o := range obs[1:] {
		if o.StartedAt.Before(start) {
			start = o.StartedAt
		}
		if o.FinishedAt.After(finish) {
			finish = o.FinishedAt
		}
	}
	start = start.UTC().Truncate(time.Second)
	finish = finish.UTC().Truncate(time.Second).Add(time.Second)
	if !finish.After(start) {
		finish = start.Add(time.Second)
	}
	return start, finish
}

func executeCheck(ctx context.Context, root string, chk policy.Check, env []string, seatbeltProfile string) (attest.Observation, error) {
	argv, err := CommandArgv(chk.Command, seatbeltProfile)
	if err != nil {
		return attest.Observation{}, err
	}
	if seatbeltProfile != "" {
		path, err := look("sandbox-exec")
		if err != nil {
			return attest.Observation{}, err
		}
		argv[0] = path
	}
	timeout := time.Duration(chk.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	start := time.Now().UTC()
	term, stdout, stderr := runCommand(ctx, argv, root, env, timeout)
	finish := time.Now().UTC()
	if !finish.After(start) {
		finish = start
	}
	name, code, err := outcome.Encode(term)
	if err != nil {
		return attest.Observation{}, err
	}
	if stdout == nil {
		stdout = []byte{}
	}
	if stderr == nil {
		stderr = []byte{}
	}
	obs := attest.Observation{
		ID:          chk.QualifiedID,
		Termination: name,
		ExitCode:    code,
		StartedAt:   start,
		FinishedAt:  finish,
		Stdout:      stdout,
		Stderr:      stderr,
	}
	if chk.Adapter != policy.AdapterExit {
		body, readErr := readReport(root, chk.Report)
		if readErr != nil {
			obs.Stderr = append(obs.Stderr, []byte("\nverlock: refused to read report\n")...)
			body = []byte{}
		}
		obs.Report = body
		obs.HasReport = true
	}
	return obs, nil
}

func readReport(root, rel string) ([]byte, error) {
	if err := policy.ValidRepoPath(rel); err != nil {
		return nil, err
	}
	full := filepath.Join(root, filepath.FromSlash(rel))
	back, err := filepath.Rel(root, full)
	if err != nil || !filepath.IsLocal(back) {
		return nil, errors.New("report path escapes the workspace")
	}
	return attest.ReadRegularLimited(full, attest.MaxArtifactBytes)
}

func localOutcome(pol policy.VerifiedPolicy, obs []attest.Observation) string {
	failed := false
	for _, o := range obs {
		chk, ok := pol.Check(o.ID)
		if !ok {
			return "error"
		}
		req := adapters.Request{
			CheckID:       chk.QualifiedID,
			Termination:   o.Termination,
			ExitCode:      o.ExitCode,
			WantExit:      chk.Require.ExitCode,
			MinExecuted:   chk.Require.MinExecuted,
			MaxFailed:     chk.Require.MaxFailed,
			MaxErrors:     chk.Require.MaxErrors,
			MaxSkipped:    chk.Require.MaxSkipped,
			MaxViolations: chk.Require.MaxViolations,
			Report:        o.Report,
		}
		var result adapters.Result
		switch chk.Adapter {
		case policy.AdapterJUnit:
			result = adapters.JUnit(req)
		case policy.AdapterRuff:
			result = adapters.Ruff(req)
		case policy.AdapterExit:
			result = adapters.ExitCode(req)
		default:
			return "error"
		}
		if len(result.Reasons) > 0 {
			failed = true
		}
	}
	if failed {
		return "failed"
	}
	return "passed"
}

func runCommand(ctx context.Context, argv []string, dir string, env []string, timeout time.Duration) (outcome.Termination, []byte, []byte) {
	if len(argv) == 0 {
		return outcome.StartFailed{Detail: "empty argv"}, []byte{}, []byte{}
	}
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Dir = dir
	cmd.Env = env
	cmd.Stdin = nil
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	stdout, err := newCapture(maxCapture)
	if err != nil {
		return outcome.StartFailed{Detail: "stdout pipe"}, []byte{}, []byte{}
	}
	stderr, err := newCapture(maxCapture)
	if err != nil {
		stdout.close()
		return outcome.StartFailed{Detail: "stderr pipe"}, []byte{}, []byte{}
	}
	cmd.Stdout = writeOnly{stdout.w}
	cmd.Stderr = writeOnly{stderr.w}
	if err := cmd.Start(); err != nil {
		stdout.close()
		stderr.close()
		return outcome.StartFailed{Detail: clip(err.Error())}, []byte{}, []byte{}
	}
	waited := make(chan error, 1)
	go func() { waited <- cmd.Wait() }()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	var (
		waitErr  error
		timedOut bool
		canceled bool
	)
	select {
	case waitErr = <-waited:
	case <-timer.C:
		timedOut = true
		killGroup(cmd)
		waitErr = <-waited
	case <-ctx.Done():
		canceled = true
		killGroup(cmd)
		waitErr = <-waited
	}
	stdout.finish()
	stderr.finish()
	out, errOut := stdout.bytes(), stderr.bytes()
	if stdout.overflow || stderr.overflow {
		return outcome.StartFailed{Detail: "output exceeded 20MiB"}, out, errOut
	}
	if canceled {
		return outcome.StartFailed{Detail: "canceled"}, out, errOut
	}
	if timedOut {
		return outcome.TimedOut{}, out, errOut
	}
	return classifyWait(waitErr), out, errOut
}

func classifyWait(err error) outcome.Termination {
	if err == nil {
		return outcome.Exited{Code: 0}
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok {
			if ws.Signaled() {
				sig := int(ws.Signal())
				if sig < 1 || sig > 127 {
					sig = 9
				}
				return outcome.Signaled{Signal: sig}
			}
			code := ws.ExitStatus()
			if code < 0 || code > 255 {
				code = 1
			}
			return outcome.Exited{Code: code}
		}
	}
	return outcome.StartFailed{Detail: clip(err.Error())}
}

func killGroup(cmd *exec.Cmd) {
	if cmd.Process == nil {
		return
	}
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	_ = cmd.Process.Kill()
}

func look(name string) (string, error) {
	path, err := exec.LookPath(name)
	if err != nil {
		return "", errors.New(name + " was not found")
	}
	return path, nil
}

func clip(s string) string {
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) > 180 {
		return s[:180]
	}
	return s
}

type writeOnly struct{ f *os.File }

func (w writeOnly) Write(p []byte) (int, error) {
	if w.f == nil {
		return 0, errors.New("closed")
	}
	return w.f.Write(p)
}

type capture struct {
	r        *os.File
	w        *os.File
	buf      bytes.Buffer
	overflow bool
	done     chan struct{}
	max      int64
}

func newCapture(max int64) (*capture, error) {
	r, w, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	c := &capture{r: r, w: w, done: make(chan struct{}), max: max}
	go func() {
		defer close(c.done)
		defer r.Close()
		var buf bytes.Buffer
		n, _ := io.Copy(&buf, io.LimitReader(r, max+1))
		if n > max {
			c.overflow = true
			c.buf.Write(buf.Bytes()[:max])
			_, _ = io.Copy(io.Discard, r)
			return
		}
		c.buf.Write(buf.Bytes())
	}()
	return c, nil
}

func (c *capture) close() {
	if c == nil || c.w == nil {
		return
	}
	c.w.Close()
	<-c.done
}

func (c *capture) finish() {
	if c == nil {
		return
	}
	if c.w != nil {
		_ = c.w.Close()
		c.w = nil
	}
	<-c.done
}

func (c *capture) bytes() []byte {
	if c == nil || c.buf.Len() == 0 {
		return []byte{}
	}
	return append([]byte(nil), c.buf.Bytes()...)
}
