// Package policy parses .verlock/policy.yaml, matches changed paths to
// profiles, and computes the canonical policy digest.
package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	"github.com/9uiLe/verlock/internal/canonjson"
	"github.com/9uiLe/verlock/internal/reason"
)

const (
	// AdapterJUnit counts leaf testcase elements in a JUnit XML report.
	AdapterJUnit = "junit-xml/v1"
	// AdapterRuff counts objects in a Ruff JSON array.
	AdapterRuff = "ruff-json/v1"
	// AdapterExit checks process termination and exit code only.
	AdapterExit = "exit-code/v1"
)

// DefaultSensitivePaths are used when the policy omits sensitivePaths.
// Patterns with a slash are relative to the repository root. Patterns
// without a slash match a base name in any directory.
var DefaultSensitivePaths = []string{
	".verlock/**",
	".github/**",
	"flake.nix",
	"flake.lock",
	"gradlew",
	"*.gradle*",
	"*.pbxproj",
	"*.xcscheme",
	"*.xctestplan",
	"Package.swift",
}

// Policy is a normalized policy. Omitted defaults have already been applied,
// so the digest does not depend on whether the author wrote them out.
type Policy struct {
	Version          int
	FailOnEmptyMatch bool
	SensitivePaths   []string
	Profiles         []Profile
	byID             map[string]Check
}

// Profile is one path-selected group of checks.
type Profile struct {
	Name   string
	Paths  []string
	Checks []Check
}

// Check is one required command and adapter.
type Check struct {
	ID             string
	QualifiedID    string
	Adapter        string
	Command        []string
	CommandString  string
	TimeoutSeconds int
	Report         string
	Require        Require
}

// Require holds adapter thresholds. MaxSkipped == nil means unlimited.
type Require struct {
	ExitCode      int
	MinExecuted   int
	MaxFailed     int
	MaxErrors     int
	MaxSkipped    *int
	MaxViolations int
}

// SensitiveMatch is one changed path that needs a human reviewer.
type SensitiveMatch struct {
	Path    string `json:"path"`
	Pattern string `json:"pattern"`
}

// Resolution is the union of profiles that matched a change set.
type Resolution struct {
	Profiles []string
	Checks   []Check
}

// Check returns the check with a qualified id ("profile/id").
func (p *Policy) Check(id string) (Check, bool) {
	if p == nil || p.byID == nil {
		return Check{}, false
	}
	c, ok := p.byID[id]
	return c, ok
}

// Resolve selects the union of profiles whose globs match any changed path.
// Renames should already have been expanded to both paths.
func (p *Policy) Resolve(paths []string) (Resolution, error) {
	var res Resolution
	matched := false
	seen := make(map[string]struct{})
	for _, prof := range p.Profiles {
		hit := false
		for _, path := range paths {
			for _, glob := range prof.Paths {
				ok, err := Match(glob, path)
				if err != nil {
					return Resolution{}, reason.Ef(reason.PolicyInvalid, "%v", err)
				}
				if ok {
					hit = true
					break
				}
			}
			if hit {
				break
			}
		}
		if !hit {
			continue
		}
		matched = true
		res.Profiles = append(res.Profiles, prof.Name)
		for _, c := range prof.Checks {
			if _, dup := seen[c.QualifiedID]; dup {
				return Resolution{}, errDuplicate(c.QualifiedID)
			}
			seen[c.QualifiedID] = struct{}{}
			res.Checks = append(res.Checks, c)
		}
	}
	if !matched {
		if p.FailOnEmptyMatch {
			return Resolution{}, errEmptyMatch()
		}
		res.Checks = []Check{}
		res.Profiles = []string{}
		return res, nil
	}
	return res, nil
}

// SensitiveMatches lists changed paths that match the effective sensitive
// patterns. Each matching pattern is reported.
func (p *Policy) SensitiveMatches(paths []string) ([]SensitiveMatch, error) {
	var out []SensitiveMatch
	for _, path := range paths {
		for _, pat := range p.SensitivePaths {
			ok, err := Match(pat, path)
			if err != nil {
				return nil, reason.Ef(reason.PolicyInvalid, "%v", err)
			}
			if ok {
				out = append(out, SensitiveMatch{Path: path, Pattern: pat})
			}
		}
	}
	if out == nil {
		out = []SensitiveMatch{}
	}
	return out, nil
}

// Digest is "sha256:" plus the hex SHA-256 of Canonical.
func (p *Policy) Digest() (string, error) {
	b, err := p.Canonical()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

type canonPolicy struct {
	Version          int            `json:"version"`
	FailOnEmptyMatch bool           `json:"failOnEmptyMatch"`
	SensitivePaths   []string       `json:"sensitivePaths"`
	Profiles         []canonProfile `json:"profiles"`
}

type canonProfile struct {
	Name   string       `json:"name"`
	Paths  []string     `json:"paths"`
	Checks []canonCheck `json:"checks"`
}

type canonCheck struct {
	ID             string          `json:"id"`
	Adapter        string          `json:"adapter"`
	Command        []string        `json:"command"`
	CommandString  string          `json:"commandString"`
	TimeoutSeconds int             `json:"timeoutSeconds"`
	Report         string          `json:"report"`
	Require        json.RawMessage `json:"require"`
}

type junitRequire struct {
	ExitCode    int  `json:"exitCode"`
	MinExecuted int  `json:"minExecuted"`
	MaxFailed   int  `json:"maxFailed"`
	MaxErrors   int  `json:"maxErrors"`
	MaxSkipped  *int `json:"maxSkipped,omitempty"`
}

type ruffRequire struct {
	ExitCode      int `json:"exitCode"`
	MaxViolations int `json:"maxViolations"`
}

type exitRequire struct {
	ExitCode int `json:"exitCode"`
}

// Canonical is the JSON document covered by Digest. Key order is the struct
// field order. Adapter thresholds that were omitted in YAML are included at
// their defaults, except maxSkipped, which is omitted when unlimited.
func (p *Policy) Canonical() ([]byte, error) {
	out := canonPolicy{
		Version:          p.Version,
		FailOnEmptyMatch: p.FailOnEmptyMatch,
		SensitivePaths:   append([]string{}, p.SensitivePaths...),
		Profiles:         make([]canonProfile, 0, len(p.Profiles)),
	}
	if out.SensitivePaths == nil {
		out.SensitivePaths = []string{}
	}
	for _, prof := range p.Profiles {
		cp := canonProfile{
			Name:   prof.Name,
			Paths:  append([]string{}, prof.Paths...),
			Checks: make([]canonCheck, 0, len(prof.Checks)),
		}
		for _, c := range prof.Checks {
			raw, err := canonRequire(c)
			if err != nil {
				return nil, err
			}
			cp.Checks = append(cp.Checks, canonCheck{
				ID:             c.ID,
				Adapter:        c.Adapter,
				Command:        append([]string{}, c.Command...),
				CommandString:  c.CommandString,
				TimeoutSeconds: c.TimeoutSeconds,
				Report:         c.Report,
				Require:        raw,
			})
		}
		out.Profiles = append(out.Profiles, cp)
	}
	return canonjson.Marshal(out)
}

func canonRequire(c Check) (json.RawMessage, error) {
	switch c.Adapter {
	case AdapterJUnit:
		return canonjson.Marshal(junitRequire{
			ExitCode:    c.Require.ExitCode,
			MinExecuted: c.Require.MinExecuted,
			MaxFailed:   c.Require.MaxFailed,
			MaxErrors:   c.Require.MaxErrors,
			MaxSkipped:  c.Require.MaxSkipped,
		})
	case AdapterRuff:
		return canonjson.Marshal(ruffRequire{
			ExitCode:      c.Require.ExitCode,
			MaxViolations: c.Require.MaxViolations,
		})
	case AdapterExit:
		return canonjson.Marshal(exitRequire{ExitCode: c.Require.ExitCode})
	default:
		return nil, errUnknownAdapter(c.Adapter)
	}
}
