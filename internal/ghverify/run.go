// Package ghverify fetches the inputs a GitHub Actions job is allowed to
// trust and runs the offline verifier. It reads the default-branch policy
// and trust file, the pull request file list, and a refs/verlock bundle.
// It does not check out pull-request code and it does not run git hooks.
package ghverify

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/9uiLe/verlock/internal/archive"
	"github.com/9uiLe/verlock/internal/attest"
	"github.com/9uiLe/verlock/internal/github"
)

// Request is a parsed target and an optional bundle ref.
// An empty BundleRef selects refs/verlock/pr-N or refs/verlock/sha-SHA.
type Request struct {
	Target    Target
	BundleRef string
	Now       time.Time
}

// Run fetches policy, trust, changed paths, and the bundle, then verifies.
// The temporary directory is removed before Run returns. The result does
// not retain file paths.
func Run(ctx context.Context, client *github.Client, req Request) Result {
	if client == nil || !req.Target.issued() {
		return Unavailable{code: CodeSourceUnavailable, msg: "verification request was not issued"}
	}
	ref := req.BundleRef
	if ref == "" {
		var err error
		ref, err = DefaultBundleRef(req.Target)
		if err != nil {
			return Unavailable{info: Info{Repo: req.Target.Repo(), PullRequest: req.Target.PullRequest()}, code: CodeBundleUnavailable, msg: err.Error()}
		}
	} else if _, err := ParseBundleRef(ref); err != nil {
		return Unavailable{info: Info{Repo: req.Target.Repo(), PullRequest: req.Target.PullRequest()}, code: CodeBundleUnavailable, msg: err.Error()}
	}
	info := Info{Repo: req.Target.Repo(), PullRequest: req.Target.PullRequest(), BundleRef: ref}

	var src github.Source
	var err error
	if req.Target.PullRequest() > 0 {
		src, err = client.PullSource(ctx, req.Target.Repo(), req.Target.PullRequest())
	} else {
		src, err = client.SHASource(ctx, req.Target.Repo(), req.Target.SHA())
	}
	if err != nil {
		return Unavailable{info: info, code: CodeSourceUnavailable, msg: clip(err)}
	}
	info.HeadSHA = src.HeadSHA
	info.BaseSHA = src.BaseSHA
	info.DefaultBranch = src.DefaultBranch
	info.PolicyBlobSHA = src.PolicyBlobSHA
	if src.DefaultBranch == "" {
		return Unavailable{info: info, code: CodeSourceUnavailable, msg: "default branch was not named"}
	}

	trust, _, err := client.Contents(ctx, req.Target.Repo(), ".verlock/trusted-keys.json", src.DefaultBranch)
	if err != nil {
		return Unavailable{info: info, code: CodeTrustUnavailable, msg: clip(err)}
	}
	changed, err := encodeChanged(src.Changed)
	if err != nil {
		return Unavailable{info: info, code: CodeSourceUnavailable, msg: clip(err)}
	}
	commit, err := client.ResolveVerlockRef(ctx, req.Target.Repo(), ref)
	if err != nil {
		return Unavailable{info: info, code: CodeBundleUnavailable, msg: clip(err)}
	}
	info.BundleCommit = commit
	body, err := client.OpenTarball(ctx, req.Target.Repo(), commit)
	if err != nil {
		return Unavailable{info: info, code: CodeBundleUnavailable, msg: clip(err)}
	}
	defer body.Close()

	dest, err := os.MkdirTemp("", "verlock-gha-")
	if err != nil {
		return Unavailable{info: info, code: CodeBundleUnavailable, msg: "cannot create a work directory"}
	}
	defer os.RemoveAll(dest)
	bundleDir := filepath.Join(dest, "bundle")
	if err := os.MkdirAll(bundleDir, 0o700); err != nil {
		return Unavailable{info: info, code: CodeBundleUnavailable, msg: "cannot create a work directory"}
	}
	if err := archive.Extract(body, bundleDir); err != nil {
		return Unavailable{info: info, code: CodeBundleUnavailable, msg: clip(err)}
	}
	attestation := filepath.Join(bundleDir, "attestation.json")
	st, err := os.Lstat(attestation)
	if err != nil || !st.Mode().IsRegular() {
		return Unavailable{info: info, code: CodeBundleInvalid, msg: "attestation.json is missing from the bundle ref"}
	}
	policyPath := filepath.Join(dest, "policy.yaml")
	trustPath := filepath.Join(dest, "trusted-keys.json")
	if err := os.WriteFile(policyPath, src.Policy, 0o600); err != nil {
		return Unavailable{info: info, code: CodeSourceUnavailable, msg: "cannot write the policy file"}
	}
	if err := os.WriteFile(trustPath, trust, 0o600); err != nil {
		return Unavailable{info: info, code: CodeTrustUnavailable, msg: "cannot write the trust file"}
	}
	verdict := attest.Verify(attest.Options{
		BundleDir:      bundleDir,
		PolicyPath:     policyPath,
		TrustPath:      trustPath,
		ExpectedCommit: src.HeadSHA,
		ExpectedBase:   src.BaseSHA,
		Changed:        changed,
		HasChanged:     true,
		Now:            req.Now,
	})
	return Verified{verdict: verdict, info: info}
}

func encodeChanged(paths []string) ([]byte, error) {
	var b bytes.Buffer
	for _, p := range paths {
		if strings.ContainsAny(p, "\n\r") {
			return nil, errors.New("changed path contains a newline")
		}
		b.WriteString(p)
		b.WriteByte('\n')
	}
	return b.Bytes(), nil
}

func clip(err error) string {
	if err == nil {
		return ""
	}
	s := strings.ReplaceAll(err.Error(), "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	if len(s) > 300 {
		s = s[:300]
	}
	return s
}
