// Package attest builds and verifies Verlock attestation bundles.
package attest

import (
	"time"

	"github.com/9uiLe/verlock/internal/adapters"
	"github.com/9uiLe/verlock/internal/attempt"
	"github.com/9uiLe/verlock/internal/policy"
	"github.com/9uiLe/verlock/internal/reason"
	"github.com/9uiLe/verlock/internal/version"
)

const (
	StatementType = "https://in-toto.io/Statement/v1"
	PredicateType = "https://github.com/9uiLe/verlock/predicate/verify/v1"
	PredicateVer  = 1

	// MaxValidity is the longest a bundle may remain verifiable after it finishes.
	MaxValidity = 30 * time.Minute
	// FutureSkew is how far startedAt or finishedAt may sit ahead of the verifier clock.
	FutureSkew = 5 * time.Minute
	// MaxArtifactBytes is the per-file limit for stdout, stderr, and reports.
	MaxArtifactBytes = 20 << 20

	freshness      = "Current PR mergeability and freshness were not queried."
	NoticePass     = "Signature and bundle content were verified offline. " + freshness
	NoticeContent  = "The signature is valid, but bundle content failed verification. " + freshness
	NoticeRejected = "The signature or bundle was not accepted. " + freshness
)

// Statement is an in-toto Statement v1 with a Verlock predicate.
type Statement struct {
	Type          string    `json:"_type"`
	Subject       []Subject `json:"subject"`
	PredicateType string    `json:"predicateType"`
	Predicate     Predicate `json:"predicate"`
}

// GitCommitName is the in-toto subject that names the attested commit.
// It is subject[0]. Its digest algorithm is sha1 for a 40-character Git
// SHA and sha256 for a 64-character Git SHA.
const GitCommitName = "gitCommit"

// Subject is one hashed name. Artifact subjects use sha256. The git commit
// subject uses sha1 or sha256, matching the commit id length.
type Subject struct {
	Name   string `json:"name"`
	Digest Digest `json:"digest"`
}

// Digest is an in-toto digest map. Empty algorithms are omitted.
type Digest struct {
	SHA1   string `json:"sha1,omitempty"`
	SHA256 string `json:"sha256,omitempty"`
}

// Predicate is the signed Verlock claim.
type Predicate struct {
	Version    int           `json:"version"`
	Target     Target        `json:"target"`
	Policy     PolicyRef     `json:"policy"`
	Timestamps Timestamps    `json:"timestamps"`
	Checks     []AttestCheck `json:"checks"`
	// Attempts is the local runner's history. Step 1 fixtures omit it.
	// The verifier displays it and still judges the artifacts itself.
	Attempts *attempt.Log `json:"attempts,omitempty"`
}

// Target identifies the git commits the bundle claims to cover.
type Target struct {
	CommitSHA string `json:"commitSHA"`
	BaseSHA   string `json:"baseSHA"`
}

// PolicyRef is the digest of the canonical policy JSON.
// BlobSHA is the Git blob id of the default-branch policy, when the
// local runner fetched it. The offline verifier does not re-fetch it.
type PolicyRef struct {
	Digest  string `json:"digest"`
	BlobSHA string `json:"blobSHA,omitempty"`
}

// Timestamps bounds the signed run. expiresAt is at most 30 minutes after finishedAt.
// The verifier rejects startedAt or finishedAt more than FutureSkew ahead of its clock.
type Timestamps struct {
	StartedAt  string `json:"startedAt"`
	FinishedAt string `json:"finishedAt"`
	ExpiresAt  string `json:"expiresAt"`
}

// AttestCheck is one signed observation. Thresholds are not stored here;
// the verifier reads them from its own policy.
type AttestCheck struct {
	ID            string     `json:"id"`
	Adapter       string     `json:"adapter"`
	Command       []string   `json:"command"`
	CommandString string     `json:"commandString"`
	ReportPath    string     `json:"reportPath"`
	Termination   string     `json:"termination"`
	ExitCode      *int       `json:"exitCode"`
	StartedAt     string     `json:"startedAt"`
	FinishedAt    string     `json:"finishedAt"`
	Artifacts     []Artifact `json:"artifacts"`
}

// Artifact is one file inside the bundle.
type Artifact struct {
	Name   string `json:"name"`
	Role   string `json:"role"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// Report is the verifier's result. OK is true only when Reasons is empty.
type Report struct {
	OK            bool            `json:"ok"`
	Verifier      string          `json:"verifier"`
	Notice        string          `json:"notice"`
	Notes         []string        `json:"notes"`
	CommitSHA     string          `json:"commitSHA,omitempty"`
	BaseSHA       string          `json:"baseSHA,omitempty"`
	PolicyDigest  string          `json:"policyDigest,omitempty"`
	PolicyPath    string          `json:"policyPath,omitempty"`
	KeyID         string          `json:"keyID,omitempty"`
	Algorithm     string          `json:"algorithm,omitempty"`
	Reasons       []reason.Reason `json:"reasons"`
	Checks        []CheckResult   `json:"checks"`
	HumanReview   HumanReview     `json:"humanReview"`
	Profiles      []string        `json:"profiles"`
	Verdict       string          `json:"verdict,omitempty"`
	Attempts      *attempt.Log    `json:"attempts,omitempty"`
	PolicyBlobSHA string          `json:"policyBlobSHA,omitempty"`
}

// CheckResult is one check row in the report.
type CheckResult struct {
	ID      string            `json:"id"`
	Adapter string            `json:"adapter"`
	OK      bool              `json:"ok"`
	Detail  string            `json:"detail"`
	Samples []adapters.Sample `json:"samples"`
}

// HumanReview says whether a person should look at the diff.
type HumanReview struct {
	Evaluated bool                    `json:"evaluated"`
	Required  bool                    `json:"required"`
	Matches   []policy.SensitiveMatch `json:"matches"`
}

// Options selects a bundle and the trust inputs. HasChanged distinguishes
// "no file list supplied" from "the diff is empty".
type Options struct {
	BundleDir      string
	PolicyPath     string
	TrustPath      string
	ExpectedCommit string
	ExpectedBase   string
	Changed        []byte
	HasChanged     bool
	Now            time.Time
}

// Observation is one check result supplied to the test signer.
type Observation struct {
	ID          string
	Termination string
	ExitCode    int
	StartedAt   time.Time
	FinishedAt  time.Time
	Stdout      []byte
	Stderr      []byte
	Report      []byte
	HasReport   bool
}

// SignInput is everything the test signer needs. It does not run commands.
// Policy must be a value Parse issued. Attempts is set by the local runner.
type SignInput struct {
	Policy       policy.VerifiedPolicy
	CommitSHA    string
	BaseSHA      string
	StartedAt    time.Time
	FinishedAt   time.Time
	Observations []Observation
	Attempts     *attempt.Log
	PolicyBlob   string
}

func newReport(policyPath string) *Report {
	return &Report{
		Verifier:    "verlock " + version.Version,
		Notes:       []string{},
		Reasons:     []reason.Reason{},
		Checks:      []CheckResult{},
		Profiles:    []string{},
		PolicyPath:  policyPath,
		HumanReview: HumanReview{Matches: []policy.SensitiveMatch{}},
	}
}

// FormatTime renders a UTC timestamp without fractional seconds.
func FormatTime(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05Z")
}
