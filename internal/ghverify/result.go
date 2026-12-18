package ghverify

import "github.com/9uiLe/verlock/internal/attest"

const (
	// CodeSourceUnavailable means the pull request, compare, changed-file
	// list, or default-branch policy could not be read.
	CodeSourceUnavailable = "source-unavailable"
	// CodeTrustUnavailable means .verlock/trusted-keys.json could not be
	// read from the default branch.
	CodeTrustUnavailable = "trust-unavailable"
	// CodeBundleUnavailable means the attestation ref or its tarball could
	// not be read.
	CodeBundleUnavailable = "bundle-unavailable"
	// CodeBundleInvalid means the tarball did not contain a regular attestation.json.
	CodeBundleInvalid = "bundle-invalid"
)

// Info is what the job asked GitHub for. It is not a verification proof.
type Info struct {
	Repo          string
	PullRequest   int
	HeadSHA       string
	BaseSHA       string
	DefaultBranch string
	BundleRef     string
	BundleCommit  string
	PolicyBlobSHA string
}

// Result is the closed set of GitHub Actions verification outcomes.
// A new case needs a ResultHandler method.
type Result interface {
	isResult()
	seal(resultMatch)
}

// Verified means the bundle was fetched and the offline verifier classified it.
type Verified struct {
	verdict attest.Verdict
	info    Info
}

// Unavailable means a required GitHub input could not be fetched.
// It is not a passing verdict and it is not a signature check.
type Unavailable struct {
	info Info
	code string
	msg  string
}

func (Verified) isResult()    {}
func (Unavailable) isResult() {}

// Verdict is the offline classification. It is nil only for a broken value.
func (v Verified) Verdict() attest.Verdict { return v.verdict }

// Info returns the fetch coordinates.
func (v Verified) Info() Info { return v.info }

// Code is a stable gha-verify code, not a verlock verify reason code.
func (u Unavailable) Code() string { return u.code }

// Message is a clipped operational error. It is not a signature judgment.
func (u Unavailable) Message() string { return u.msg }

// Info returns whatever coordinates were known before the fetch stopped.
func (u Unavailable) Info() Info { return u.info }

type resultMatch interface {
	verified(Verified)
	unavailable(Unavailable)
}

func (v Verified) seal(m resultMatch)    { m.verified(v) }
func (u Unavailable) seal(m resultMatch) { m.unavailable(u) }

// ResultHandler handles every GitHub Actions verification outcome.
type ResultHandler[T any] interface {
	Verified(Verified) T
	Unavailable(Unavailable) T
}

// MatchResult dispatches r to the one handler method it corresponds to.
func MatchResult[T any](r Result, h ResultHandler[T]) T {
	if h == nil {
		var zero T
		return zero
	}
	if r == nil {
		return h.Unavailable(Unavailable{code: CodeSourceUnavailable, msg: "verification result was not issued"})
	}
	box := &resultBox[T]{h: h}
	r.seal(box)
	return box.out
}

type resultBox[T any] struct {
	h   ResultHandler[T]
	out T
}

func (b *resultBox[T]) verified(v Verified)       { b.out = b.h.Verified(v) }
func (b *resultBox[T]) unavailable(u Unavailable) { b.out = b.h.Unavailable(u) }
