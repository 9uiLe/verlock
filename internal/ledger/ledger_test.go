package ledger

import (
	"path/filepath"
	"testing"

	"github.com/9uiLe/verlock/internal/attempt"
)

func TestBeginFinishAndCrashedAttempt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ledger", "pr.json")
	meta := Meta{Scope: attempt.ScopePR, Repo: "acme/widget", PR: 7, CommitSHA: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", StartedAt: "2026-12-18T00:00:00Z"}
	first, err := Begin(path, meta)
	if err != nil {
		t.Fatal(err)
	}
	if first.Count != 1 || first.History[0].Outcome != attempt.OutcomeRunning {
		t.Fatalf("%+v", first)
	}
	meta.StartedAt = "2026-12-18T00:05:00Z"
	meta.CommitSHA = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	second, err := Begin(path, meta)
	if err != nil {
		t.Fatal(err)
	}
	if second.Count != 2 || second.Failures != 1 {
		t.Fatalf("count %d failures %d", second.Count, second.Failures)
	}
	if second.History[0].Outcome != attempt.OutcomeError {
		t.Fatalf("crashed attempt %+v", second.History[0])
	}
	final, err := Finish(path, 2, attempt.OutcomePassed, "ok", "2026-12-18T00:06:00Z")
	if err != nil {
		t.Fatal(err)
	}
	if final.Count != 2 || final.Failures != 1 || final.History[len(final.History)-1].Outcome != attempt.OutcomePassed {
		t.Fatalf("%+v", final)
	}
	if _, err := Finish(path, 2, attempt.OutcomePassed, "again", "2026-12-18T00:07:00Z"); err == nil {
		t.Fatal("finished the same attempt twice")
	}
}
