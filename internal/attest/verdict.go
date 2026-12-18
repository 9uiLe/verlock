package attest

import "github.com/9uiLe/verlock/internal/reason"

const (
	VerdictPass    = "verified-pass"
	VerdictReview  = "verified-needs-human-review"
	VerdictFailed  = "failed-verification"
	VerdictOffline = "offline-verified"
)

// Verdict is the closed set of verification outcomes. Adding a case
// requires a new VerdictHandler method, which breaks every renderer
// and the exit-code mapping until they handle it.
type Verdict interface {
	isVerdict()
	seal(verdictMatch)
}

// VerifiedPass means the signature and the bundle content matched the
// policy, and sensitive-path review was evaluated without a hit.
type VerifiedPass struct{ report *Report }

// VerifiedNeedsHumanReview means verification passed and at least one
// changed path matched the sensitive-path patterns. The exit code stays 0.
type VerifiedNeedsHumanReview struct{ report *Report }

// FailedVerification means the signature or the bundle content was rejected.
type FailedVerification struct{ report *Report }

// OfflineVerified means the signature and the included checks passed, and
// changed files were not supplied, so profile selection was not evaluated.
type OfflineVerified struct{ report *Report }

func (VerifiedPass) isVerdict()             {}
func (VerifiedNeedsHumanReview) isVerdict() {}
func (FailedVerification) isVerdict()       {}
func (OfflineVerified) isVerdict()          {}

// Report returns the rendered facts. It is empty only for a broken value.
func (v VerifiedPass) Report() *Report             { return v.report }
func (v VerifiedNeedsHumanReview) Report() *Report { return v.report }
func (v FailedVerification) Report() *Report       { return v.report }
func (v OfflineVerified) Report() *Report          { return v.report }

type verdictMatch interface {
	pass(VerifiedPass)
	review(VerifiedNeedsHumanReview)
	failed(FailedVerification)
	offline(OfflineVerified)
}

func (v VerifiedPass) seal(m verdictMatch)             { m.pass(v) }
func (v VerifiedNeedsHumanReview) seal(m verdictMatch) { m.review(v) }
func (v FailedVerification) seal(m verdictMatch)       { m.failed(v) }
func (v OfflineVerified) seal(m verdictMatch)          { m.offline(v) }

// VerdictHandler handles every verification outcome.
type VerdictHandler[T any] interface {
	VerifiedPass(VerifiedPass) T
	VerifiedNeedsHumanReview(VerifiedNeedsHumanReview) T
	FailedVerification(FailedVerification) T
	OfflineVerified(OfflineVerified) T
}

// MatchVerdict dispatches v to the one handler method it corresponds to.
func MatchVerdict[T any](v Verdict, h VerdictHandler[T]) T {
	if h == nil {
		var zero T
		return zero
	}
	if v == nil {
		return h.FailedVerification(FailedVerification{report: rejectedReport("verification verdict was not issued")})
	}
	box := &verdictBox[T]{h: h}
	v.seal(box)
	return box.out
}

type verdictBox[T any] struct {
	h   VerdictHandler[T]
	out T
}

func (b *verdictBox[T]) pass(v VerifiedPass)               { b.out = b.h.VerifiedPass(v) }
func (b *verdictBox[T]) review(v VerifiedNeedsHumanReview) { b.out = b.h.VerifiedNeedsHumanReview(v) }
func (b *verdictBox[T]) failed(v FailedVerification)       { b.out = b.h.FailedVerification(v) }
func (b *verdictBox[T]) offline(v OfflineVerified)         { b.out = b.h.OfflineVerified(v) }

// Classify turns a finished report into the closed verdict.
// Human review does not override a failed verification.
func Classify(rep *Report) Verdict {
	if rep == nil {
		return FailedVerification{report: rejectedReport("verification report was not issued")}
	}
	switch {
	case !rep.OK || rep.Notice != NoticePass:
		rep.Verdict = VerdictFailed
		return FailedVerification{report: rep}
	case rep.HumanReview.Required:
		rep.Verdict = VerdictReview
		return VerifiedNeedsHumanReview{report: rep}
	case !rep.HumanReview.Evaluated:
		rep.Verdict = VerdictOffline
		return OfflineVerified{report: rep}
	default:
		rep.Verdict = VerdictPass
		return VerifiedPass{report: rep}
	}
}

func rejectedReport(msg string) *Report {
	return &Report{
		OK:          false,
		Notice:      NoticeRejected,
		Verdict:     VerdictFailed,
		Notes:       []string{},
		Reasons:     []reason.Reason{reason.R(reason.SignatureInvalid, msg)},
		Checks:      []CheckResult{},
		Profiles:    []string{},
		HumanReview: HumanReview{Matches: nil},
	}
}
