// Package attempt is the signed history of local runs for one pull request
// or commit. The verifier displays it and does not treat it as a pass bit.
package attempt

import (
	"regexp"
	"time"

	"github.com/9uiLe/verlock/internal/reason"
)

const (
	ScopePR  = "pr"
	ScopeSHA = "sha"

	OutcomeRunning = "running"
	OutcomePassed  = "passed"
	OutcomeFailed  = "failed"
	OutcomeError   = "error"

	// MaxHistory is the number of recent attempts stored and signed.
	// Count and Failures remain the full totals.
	MaxHistory = 64
)

var (
	repoRE = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
	shaRE  = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// Log is the attempt ledger snapshot included in a predicate.
type Log struct {
	Scope       string  `json:"scope"`
	Repo        string  `json:"repo"`
	PullRequest int     `json:"pullRequest,omitempty"`
	CommitSHA   string  `json:"commitSHA"`
	Count       int     `json:"count"`
	Failures    int     `json:"failures"`
	History     []Entry `json:"history"`
}

// Entry is one recorded attempt.
type Entry struct {
	N          int    `json:"n"`
	CommitSHA  string `json:"commitSHA"`
	StartedAt  string `json:"startedAt"`
	FinishedAt string `json:"finishedAt,omitempty"`
	Outcome    string `json:"outcome"`
	Detail     string `json:"detail,omitempty"`
}

// Validate checks the signed shape. It does not decide pass or fail.
func (l *Log) Validate() error {
	if l == nil {
		return reason.E(reason.MetadataInvalid, "attempt log is missing")
	}
	if l.Scope != ScopePR && l.Scope != ScopeSHA {
		return reason.E(reason.MetadataInvalid, "attempt scope must be pr or sha")
	}
	if !repoRE.MatchString(l.Repo) {
		return reason.E(reason.MetadataInvalid, "attempt repo is invalid")
	}
	if l.Scope == ScopePR && (l.PullRequest < 1 || l.PullRequest > 1_000_000_000) {
		return reason.E(reason.MetadataInvalid, "attempt pull request number is invalid")
	}
	if l.Scope == ScopeSHA && l.PullRequest != 0 {
		return reason.E(reason.MetadataInvalid, "sha attempt must not name a pull request")
	}
	if l.CommitSHA != "" && !shaRE.MatchString(l.CommitSHA) {
		return reason.E(reason.MetadataInvalid, "attempt commit SHA is invalid")
	}
	if l.Count < 0 || l.Count > 100_000 || l.Failures < 0 || l.Failures > l.Count {
		return reason.E(reason.MetadataInvalid, "attempt counts are invalid")
	}
	if len(l.History) > MaxHistory || len(l.History) > l.Count {
		return reason.E(reason.MetadataInvalid, "attempt history is longer than the recorded count")
	}
	for _, e := range l.History {
		if e.N < 1 || e.N > l.Count {
			return reason.E(reason.MetadataInvalid, "attempt number is outside the recorded count")
		}
		switch e.Outcome {
		case OutcomeRunning, OutcomePassed, OutcomeFailed, OutcomeError:
		default:
			return reason.E(reason.MetadataInvalid, "attempt outcome is invalid")
		}
		if e.CommitSHA != "" && !shaRE.MatchString(e.CommitSHA) {
			return reason.E(reason.MetadataInvalid, "attempt entry commit SHA is invalid")
		}
		if e.Outcome != OutcomeRunning {
			if _, err := time.Parse(time.RFC3339, e.StartedAt); err != nil {
				return reason.E(reason.MetadataInvalid, "attempt startedAt is not RFC3339")
			}
			if _, err := time.Parse(time.RFC3339, e.FinishedAt); err != nil {
				return reason.E(reason.MetadataInvalid, "attempt finishedAt is not RFC3339")
			}
		}
		if len(e.Detail) > 200 {
			return reason.E(reason.MetadataInvalid, "attempt detail is too long")
		}
	}
	return nil
}

// Summary is a single line for a verification report.
func (l *Log) Summary() string {
	if l == nil {
		return ""
	}
	return "attempt history: count=" + itoa(l.Count) + " failures=" + itoa(l.Failures) + " scope=" + l.Scope
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [16]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
