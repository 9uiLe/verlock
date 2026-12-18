package ghverify

import (
	"errors"
	"fmt"
	"strconv"

	"github.com/9uiLe/verlock/internal/commitsha"
	"github.com/9uiLe/verlock/internal/github"
)

// Target is a pull request or a commit this package accepted.
// Exactly one of the two is set. Callers cannot assemble a mix.
type Target struct {
	repo string
	pr   int
	sha  string
}

// ParseTarget accepts owner/name and exactly one of a pull request number or a commit SHA.
func ParseTarget(repo string, pr int, sha string) (Target, error) {
	if _, _, err := github.ParseRepo(repo); err != nil {
		return Target{}, err
	}
	switch {
	case pr != 0 && sha != "":
		return Target{}, errors.New("set only one of pull request and sha")
	case pr != 0:
		if pr < 1 || pr > 1_000_000_000 {
			return Target{}, errors.New("pull request number is invalid")
		}
		return Target{repo: repo, pr: pr}, nil
	case sha != "":
		if !commitsha.Valid(sha) {
			return Target{}, errors.New("sha must be 40 or 64 lowercase hex characters")
		}
		return Target{repo: repo, sha: sha}, nil
	default:
		return Target{}, errors.New("set a pull request number or a commit SHA")
	}
}

func (t Target) issued() bool { return t.repo != "" && (t.pr > 0 || t.sha != "") }

// Repo is owner/name.
func (t Target) Repo() string { return t.repo }

// PullRequest is the pull request number, or 0 when the target is a commit.
func (t Target) PullRequest() int { return t.pr }

// SHA is the commit, or empty when the target is a pull request.
func (t Target) SHA() string { return t.sha }

// DefaultBundleRef is the orphan ref verlock run publishes for this target.
func DefaultBundleRef(t Target) (string, error) {
	if !t.issued() {
		return "", errors.New("bundle ref requires a target")
	}
	if t.pr > 0 {
		return "refs/verlock/pr-" + strconv.Itoa(t.pr), nil
	}
	ref := "refs/verlock/sha-" + t.sha
	if !github.ValidVerlockRef(ref) {
		return "", errors.New("commit SHA does not form a verlock ref")
	}
	return ref, nil
}

// ParseBundleRef accepts a dedicated attestation ref. Branch and tag names are rejected.
func ParseBundleRef(ref string) (string, error) {
	if !github.ValidVerlockRef(ref) {
		return "", fmt.Errorf("bundle ref must look like refs/verlock/pr-1")
	}
	return ref, nil
}
