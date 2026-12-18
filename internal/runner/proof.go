package runner

import (
	"context"
	"errors"
	"os"
	"regexp"
	"time"

	"github.com/9uiLe/verlock/internal/attempt"
	"github.com/9uiLe/verlock/internal/attest"
	"github.com/9uiLe/verlock/internal/dsse"
	"github.com/9uiLe/verlock/internal/github"
	"github.com/9uiLe/verlock/internal/policy"
	"github.com/9uiLe/verlock/internal/signer"
)

var (
	shaRE  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	blobRE = regexp.MustCompile(`^[0-9a-f]{40}$|^[0-9a-f]{64}$`)
)

// FetchInput is untrusted data collected by the GitHub and archive shells.
type FetchInput struct {
	Repo       string
	PR         int
	Head       string
	Base       string
	Changed    []string
	PolicyYAML []byte
	BlobSHA    string
	Root       string
}

// FetchedSourceProof is a repository snapshot and default-branch policy
// this package accepted. Downstream execution requires it.
type FetchedSourceProof struct {
	repo    string
	pr      int
	head    string
	base    string
	changed []string
	policy  policy.VerifiedPolicy
	blobSHA string
	root    string
}

// Accept checks fetch results and mints a source proof.
// Policy YAML is parsed here, so a caller cannot pass an unverified policy.
func Accept(in FetchInput) (FetchedSourceProof, error) {
	if _, _, err := github.ParseRepo(in.Repo); err != nil {
		return FetchedSourceProof{}, err
	}
	if in.PR < 0 || in.PR > 1_000_000_000 {
		return FetchedSourceProof{}, errors.New("pull request number is invalid")
	}
	if !shaRE.MatchString(in.Head) || !shaRE.MatchString(in.Base) {
		return FetchedSourceProof{}, errors.New("head and base SHAs must be 64 lowercase hex characters")
	}
	if !blobRE.MatchString(in.BlobSHA) {
		return FetchedSourceProof{}, errors.New("policy blob SHA is invalid")
	}
	for _, p := range in.Changed {
		if err := policy.ValidRepoPath(p); err != nil {
			return FetchedSourceProof{}, err
		}
	}
	pol, err := policy.Parse(in.PolicyYAML)
	if err != nil {
		return FetchedSourceProof{}, err
	}
	st, err := os.Lstat(in.Root)
	if err != nil {
		return FetchedSourceProof{}, err
	}
	if !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
		return FetchedSourceProof{}, errors.New("source root is not a real directory")
	}
	changed := append([]string{}, in.Changed...)
	return FetchedSourceProof{
		repo:    in.Repo,
		pr:      in.PR,
		head:    in.Head,
		base:    in.Base,
		changed: changed,
		policy:  pol,
		blobSHA: in.BlobSHA,
		root:    in.Root,
	}, nil
}

func (p FetchedSourceProof) Issued() bool { return p.policy.Issued() && p.root != "" }

func (p FetchedSourceProof) Repo() string                  { return p.repo }
func (p FetchedSourceProof) PR() int                       { return p.pr }
func (p FetchedSourceProof) Head() string                  { return p.head }
func (p FetchedSourceProof) Base() string                  { return p.base }
func (p FetchedSourceProof) Changed() []string             { return append([]string{}, p.changed...) }
func (p FetchedSourceProof) Policy() policy.VerifiedPolicy { return p.policy }
func (p FetchedSourceProof) BlobSHA() string               { return p.blobSHA }
func (p FetchedSourceProof) Root() string                  { return p.root }

// ExecutionProof is a finished local run. Bundle assembly requires it.
type ExecutionProof struct {
	source   FetchedSourceProof
	started  time.Time
	finished time.Time
	obs      []attest.Observation
	attempts *attempt.Log
	outcome  string
}

func newExecution(source FetchedSourceProof, started, finished time.Time, obs []attest.Observation, attempts *attempt.Log, outcome string) (ExecutionProof, error) {
	if !source.Issued() {
		return ExecutionProof{}, errors.New("execution requires a fetched source proof")
	}
	if started.IsZero() || finished.Before(started) {
		return ExecutionProof{}, errors.New("execution timestamps are invalid")
	}
	if attempts != nil {
		if err := attempts.Validate(); err != nil {
			return ExecutionProof{}, err
		}
	}
	return ExecutionProof{
		source:   source,
		started:  started,
		finished: finished,
		obs:      append([]attest.Observation(nil), obs...),
		attempts: attempts,
		outcome:  outcome,
	}, nil
}

func (p ExecutionProof) Issued() bool           { return p.source.Issued() && !p.started.IsZero() }
func (p ExecutionProof) Outcome() string        { return p.outcome }
func (p ExecutionProof) Attempts() *attempt.Log { return p.attempts }
func (p ExecutionProof) Observations() []attest.Observation {
	return append([]attest.Observation(nil), p.obs...)
}

// Assemble builds and signs a bundle from an execution proof.
func Assemble(ctx context.Context, proof ExecutionProof, sig signer.Signer) (attest.Statement, map[string][]byte, dsse.Envelope, error) {
	if !proof.Issued() {
		return attest.Statement{}, nil, dsse.Envelope{}, errors.New("execution proof was not issued")
	}
	if sig == nil {
		return attest.Statement{}, nil, dsse.Envelope{}, errors.New("missing signer")
	}
	st, files, err := attest.Build(attest.SignInput{
		Policy:       proof.source.policy,
		CommitSHA:    proof.source.head,
		BaseSHA:      proof.source.base,
		StartedAt:    proof.started,
		FinishedAt:   proof.finished,
		Observations: proof.obs,
		Attempts:     proof.attempts,
		PolicyBlob:   proof.source.blobSHA,
	})
	if err != nil {
		return attest.Statement{}, nil, dsse.Envelope{}, err
	}
	env, _, err := attest.SignStatement(st, signer.Keys(ctx, sig))
	if err != nil {
		return attest.Statement{}, nil, dsse.Envelope{}, err
	}
	return st, files, env, nil
}
