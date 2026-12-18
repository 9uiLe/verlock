package policy

import "github.com/9uiLe/verlock/internal/reason"

// VerifiedPolicy is a policy this package parsed and normalized.
// The zero value is not verified. Only Parse mints a verified value;
// the parsed document is an unexported field, so other packages cannot
// assemble a policy the digest and resolver will accept.
type VerifiedPolicy struct {
	p *Policy
}

// Parse decodes policy YAML and returns a verified policy.
// Duplicate keys, anchors, unknown fields, and unknown adapters are rejected.
func Parse(data []byte) (VerifiedPolicy, error) {
	p, err := parse(data)
	if err != nil {
		return VerifiedPolicy{}, err
	}
	return VerifiedPolicy{p: p}, nil
}

// Issued reports whether Parse produced this value.
func (v VerifiedPolicy) Issued() bool { return v.p != nil }

func (v VerifiedPolicy) need() error {
	if v.p == nil {
		return reason.E(reason.PolicyInvalid, "policy was not verified")
	}
	return nil
}

// Canonical is the JSON document covered by Digest.
func (v VerifiedPolicy) Canonical() ([]byte, error) {
	if err := v.need(); err != nil {
		return nil, err
	}
	return v.p.Canonical()
}

// Digest is the canonical policy digest. It refuses a zero VerifiedPolicy.
func (v VerifiedPolicy) Digest() (string, error) {
	if err := v.need(); err != nil {
		return "", err
	}
	return v.p.Digest()
}

// Resolve selects profiles for a change set.
func (v VerifiedPolicy) Resolve(paths []string) (Resolution, error) {
	if err := v.need(); err != nil {
		return Resolution{}, err
	}
	return v.p.Resolve(paths)
}

// SensitiveMatches lists changed paths that match the sensitive-path patterns.
func (v VerifiedPolicy) SensitiveMatches(paths []string) ([]SensitiveMatch, error) {
	if err := v.need(); err != nil {
		return nil, err
	}
	return v.p.SensitiveMatches(paths)
}

// Check returns the check with a qualified id ("profile/id").
func (v VerifiedPolicy) Check(id string) (Check, bool) {
	if v.p == nil {
		return Check{}, false
	}
	return v.p.Check(id)
}

// FailOnEmptyMatch reports the normalized empty-match setting.
func (v VerifiedPolicy) FailOnEmptyMatch() bool {
	return v.p != nil && v.p.FailOnEmptyMatch
}

// SensitivePaths returns a copy of the normalized sensitive-path patterns.
func (v VerifiedPolicy) SensitivePaths() []string {
	if v.p == nil {
		return nil
	}
	return append([]string{}, v.p.SensitivePaths...)
}
