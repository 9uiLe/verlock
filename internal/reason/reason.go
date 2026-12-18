// Package reason lists stable verification failure codes.
package reason

import "fmt"

// Reason is one machine-readable verification failure.
type Reason struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	CheckID string `json:"checkID,omitempty"`
}

// Error is a coded error returned by parsers and cryptographic helpers.
type Error struct {
	Code string
	Msg  string
}

func (e *Error) Error() string {
	if e == nil {
		return ""
	}
	if e.Msg == "" {
		return e.Code
	}
	return e.Code + ": " + e.Msg
}

// E builds a coded error.
func E(code, msg string) *Error {
	return &Error{Code: code, Msg: msg}
}

// Ef builds a coded error with a formatted message.
func Ef(code, format string, args ...any) *Error {
	return &Error{Code: code, Msg: fmt.Sprintf(format, args...)}
}

// R builds a reason without a check id.
func R(code, msg string) Reason {
	return Reason{Code: code, Message: msg}
}

// RC builds a reason for one check.
func RC(code, checkID, msg string) Reason {
	return Reason{Code: code, Message: msg, CheckID: checkID}
}

const (
	PolicyInvalid     = "policy-invalid"
	TrustInvalid      = "trust-invalid"
	ChangedFiles      = "changed-files-invalid"
	BundleUnreadable  = "bundle-unreadable"
	EnvelopeInvalid   = "envelope-invalid"
	DuplicateJSONKey  = "duplicate-json-key"
	PayloadType       = "payload-type"
	StatementInvalid  = "statement-invalid"
	StatementType     = "statement-type"
	PredicateType     = "predicate-type"
	SignatureInvalid  = "signature-invalid"
	UnknownKey        = "unknown-key"
	KeyValidity       = "key-validity"
	MetadataInvalid   = "metadata-invalid"
	Expired           = "expired"
	PolicyDigest      = "policy-digest"
	CommitSHA         = "commit-sha"
	BaseSHA           = "base-sha"
	CommandMismatch   = "command-mismatch"
	AdapterMismatch   = "adapter-mismatch"
	ReportPath        = "report-path"
	MissingCheck      = "missing-check"
	ExtraCheck        = "extra-check"
	DuplicateCheck    = "duplicate-check"
	EmptyProfileMatch = "empty-profile-match"
	ArtifactMissing   = "artifact-missing"
	ArtifactSize      = "artifact-size"
	ArtifactDigest    = "artifact-digest"
	ArtifactSet       = "artifact-set"
	Termination       = "termination"
	ExitCode          = "exit-code"
	JUnitParse        = "junit-parse"
	JUnitXXE          = "junit-xxe"
	JUnitAttr         = "junit-attribute-mismatch"
	JUnitDup          = "junit-duplicate-id"
	JUnitMinExecuted  = "junit-min-executed"
	JUnitMaxFailed    = "junit-max-failed"
	JUnitMaxErrors    = "junit-max-errors"
	JUnitMaxSkipped   = "junit-max-skipped"
	RuffParse         = "ruff-parse"
	RuffEmpty         = "ruff-empty"
	RuffMaxViolations = "ruff-max-violations"
)
