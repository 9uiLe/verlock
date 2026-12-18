// Package ledger stores per-pull-request and per-commit run attempts under
// the verlock home directory. The file is the snapshot that gets signed.
package ledger

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"syscall"

	"github.com/9uiLe/verlock/internal/attempt"
	"github.com/9uiLe/verlock/internal/jsonstrict"
)

// Meta identifies the attempt that is about to start.
type Meta struct {
	Scope     string
	Repo      string
	PR        int
	CommitSHA string
	StartedAt string
}

// Begin appends a running attempt and converts any unfinished previous
// attempt into an error, so a crashed run is visible to the next signature.
func Begin(path string, meta Meta) (attempt.Log, error) {
	var out attempt.Log
	err := withLock(path, func(current *attempt.Log) error {
		if current.Count == 0 && current.Scope == "" {
			*current = attempt.Log{
				Scope:       meta.Scope,
				Repo:        meta.Repo,
				PullRequest: meta.PR,
				History:     []attempt.Entry{},
			}
		}
		if current.Scope != meta.Scope || current.Repo != meta.Repo || current.PullRequest != meta.PR {
			return errors.New("attempt ledger identity does not match this run")
		}
		for i := range current.History {
			if current.History[i].Outcome != attempt.OutcomeRunning {
				continue
			}
			current.History[i].Outcome = attempt.OutcomeError
			current.History[i].Detail = "previous attempt did not finish"
			current.History[i].FinishedAt = meta.StartedAt
			current.Failures++
		}
		current.Count++
		current.CommitSHA = meta.CommitSHA
		current.History = append(current.History, attempt.Entry{
			N:         current.Count,
			CommitSHA: meta.CommitSHA,
			StartedAt: meta.StartedAt,
			Outcome:   attempt.OutcomeRunning,
		})
		trim(current)
		if err := current.Validate(); err != nil {
			return err
		}
		out = clone(*current)
		return nil
	})
	return out, err
}

// Finish records the outcome of attempt n.
func Finish(path string, n int, outcome, detail, finishedAt string) (attempt.Log, error) {
	var out attempt.Log
	err := withLock(path, func(current *attempt.Log) error {
		var found *attempt.Entry
		for i := range current.History {
			if current.History[i].N == n {
				found = &current.History[i]
				break
			}
		}
		if found == nil || found.Outcome != attempt.OutcomeRunning {
			return errors.New("attempt is not the running entry")
		}
		switch outcome {
		case attempt.OutcomePassed:
		case attempt.OutcomeFailed, attempt.OutcomeError:
			current.Failures++
		default:
			return errors.New("attempt outcome is invalid")
		}
		if len(detail) > 200 {
			detail = detail[:200]
		}
		found.Outcome = outcome
		found.Detail = detail
		found.FinishedAt = finishedAt
		trim(current)
		if err := current.Validate(); err != nil {
			return err
		}
		out = clone(*current)
		return nil
	})
	return out, err
}

func trim(log *attempt.Log) {
	if len(log.History) > attempt.MaxHistory {
		log.History = append([]attempt.Entry(nil), log.History[len(log.History)-attempt.MaxHistory:]...)
	}
}

func clone(in attempt.Log) attempt.Log {
	in.History = append([]attempt.Entry(nil), in.History...)
	return in
}

func withLock(path string, fn func(*attempt.Log) error) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	st, err := f.Stat()
	if err != nil {
		return err
	}
	var log attempt.Log
	if st.Size() > 0 {
		if st.Size() > 1<<20 {
			return errors.New("attempt ledger exceeds 1MiB")
		}
		buf := make([]byte, st.Size())
		if _, err := f.Read(buf); err != nil {
			return err
		}
		if err := jsonstrict.Unmarshal(buf, &log); err != nil {
			return err
		}
	} else {
		log.History = []attempt.Entry{}
	}
	if err := fn(&log); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(log, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if _, err := f.Seek(0, 0); err != nil {
		return err
	}
	if err := f.Truncate(0); err != nil {
		return err
	}
	_, err = f.Write(raw)
	return err
}
