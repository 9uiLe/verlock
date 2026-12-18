package ghverify

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/9uiLe/verlock/internal/attempt"
	"github.com/9uiLe/verlock/internal/attest"
	"github.com/9uiLe/verlock/internal/github"
	"github.com/9uiLe/verlock/internal/keys"
	"github.com/9uiLe/verlock/internal/policy"
)

const (
	headSHA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	baseSHA = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	blobSHA = "dddddddddddddddddddddddddddddddddddddddd"
	refSHA  = "cccccccccccccccccccccccccccccccccccccccc"
)

const ghaPolicy = `
version: 1
failOnEmptyMatch: true
sensitivePaths: [".github/**"]
profiles:
  go:
    paths: ["**/*.go"]
    checks:
      - id: vet
        adapter: exit-code/v1
        command: ["go", "vet", "./..."]
        timeoutSeconds: 60
`

func TestRunHumanReviewUsesDefaultBranchAndAttemptHistory(t *testing.T) {
	var policyRefs []string
	srv := fixtureServer(t, headSHA, &policyRefs)
	defer srv.Close()
	target, err := ParseTarget("acme/widget", 4, "")
	if err != nil {
		t.Fatal(err)
	}
	res := Run(context.Background(), &github.Client{BaseURL: srv.URL, HTTP: srv.Client()}, Request{
		Target: target,
		Now:    time.Date(2026, 12, 17, 0, 2, 0, 0, time.UTC),
	})
	verified, ok := res.(Verified)
	if !ok {
		t.Fatalf("%T %s", res, Summary(res))
	}
	if _, ok := verified.Verdict().(attest.VerifiedNeedsHumanReview); !ok {
		t.Fatalf("%T\n%s", verified.Verdict(), Summary(res))
	}
	if verified.Info().BundleRef != "refs/verlock/pr-4" || verified.Info().DefaultBranch != "main" {
		t.Fatalf("%+v", verified.Info())
	}
	if verified.Info().HeadSHA != headSHA || verified.Info().BundleCommit != refSHA {
		t.Fatalf("%+v", verified.Info())
	}
	for _, ref := range policyRefs {
		if ref != "main" {
			t.Fatalf("policy or trust read from %q", ref)
		}
	}
	if len(policyRefs) != 2 {
		t.Fatalf("content fetches: %v", policyRefs)
	}
	md := Summary(res)
	for _, want := range []string{
		"## Verlock: verified-needs-human-review",
		".github/workflows/ci.yml",
		"Attempt history",
		"Failures",
		"&lt;script&gt;",
		"refs/verlock/pr-4",
		"default branch",
	} {
		if !strings.Contains(md, want) {
			t.Fatalf("missing %q\n%s", want, md)
		}
	}
	if strings.Contains(md, "<script>") {
		t.Fatal(md)
	}
	if code := MatchResult(res, exitHandler{}); code != 0 {
		t.Fatalf("exit %d", code)
	}
}

func TestRunFailedVerificationExitsNonZero(t *testing.T) {
	srv := fixtureServer(t, "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee", nil)
	defer srv.Close()
	target, err := ParseTarget("acme/widget", 4, "")
	if err != nil {
		t.Fatal(err)
	}
	res := Run(context.Background(), &github.Client{BaseURL: srv.URL, HTTP: srv.Client()}, Request{
		Target: target,
		Now:    time.Date(2026, 12, 17, 0, 2, 0, 0, time.UTC),
	})
	verified, ok := res.(Verified)
	if !ok {
		t.Fatalf("%s", Summary(res))
	}
	if _, ok := verified.Verdict().(attest.FailedVerification); !ok {
		t.Fatalf("%T", verified.Verdict())
	}
	md := Summary(res)
	if !strings.Contains(md, "## Verlock: failed-verification") || strings.Contains(md, "## Verlock: verified-pass") {
		t.Fatal(md)
	}
	if code := MatchResult(res, exitHandler{}); code != 1 {
		t.Fatalf("exit %d", code)
	}
}

func TestRunMissingBundleRef(t *testing.T) {
	mux := http.NewServeMux()
	installSource(mux, headSHA, []byte("version: 1\n"), []byte(`{"version":1,"keys":[]}`), nil)
	mux.HandleFunc("/repos/acme/widget/git/ref/verlock/pr-4", func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	target, err := ParseTarget("acme/widget", 4, "")
	if err != nil {
		t.Fatal(err)
	}
	res := Run(context.Background(), &github.Client{BaseURL: srv.URL, HTTP: srv.Client()}, Request{Target: target})
	got, ok := res.(Unavailable)
	if !ok || got.Code() != CodeBundleUnavailable {
		t.Fatalf("%T %s", res, Summary(res))
	}
	if code := MatchResult(res, exitHandler{}); code != 1 {
		t.Fatalf("exit %d", code)
	}
	if !strings.Contains(Summary(res), "failed-verification") || !strings.Contains(Summary(res), CodeBundleUnavailable) {
		t.Fatal(Summary(res))
	}
}

func TestParseTargetAndBundleRef(t *testing.T) {
	if _, err := ParseTarget("acme/widget", 1, headSHA); err == nil {
		t.Fatal("accepted both targets")
	}
	if _, err := ParseTarget("acme/widget", 0, "abc"); err == nil {
		t.Fatal("accepted a short sha")
	}
	target, err := ParseTarget("acme/widget", 12, "")
	if err != nil {
		t.Fatal(err)
	}
	ref, err := DefaultBundleRef(target)
	if err != nil || ref != "refs/verlock/pr-12" {
		t.Fatal(ref, err)
	}
	shaTarget, err := ParseTarget("acme/widget", 0, headSHA)
	if err != nil {
		t.Fatal(err)
	}
	ref, err = DefaultBundleRef(shaTarget)
	if err != nil || ref != "refs/verlock/sha-"+headSHA {
		t.Fatal(ref, err)
	}
	if _, err := ParseBundleRef("refs/heads/main"); err == nil {
		t.Fatal("accepted a branch ref")
	}
}

type exitHandler struct{}

func (exitHandler) Verified(v Verified) int {
	return attest.MatchVerdict(v.Verdict(), verdictExit{})
}
func (exitHandler) Unavailable(Unavailable) int { return 1 }

type verdictExit struct{}

func (verdictExit) VerifiedPass(attest.VerifiedPass) int                         { return 0 }
func (verdictExit) VerifiedNeedsHumanReview(attest.VerifiedNeedsHumanReview) int { return 0 }
func (verdictExit) FailedVerification(attest.FailedVerification) int             { return 1 }
func (verdictExit) OfflineVerified(attest.OfflineVerified) int                   { return 0 }

func fixtureServer(t *testing.T, apiHead string, refs *[]string) *httptest.Server {
	t.Helper()
	bundle, trust := writeBundle(t)
	tarBytes := tarDir(t, bundle)
	mux := http.NewServeMux()
	installSource(mux, apiHead, []byte(ghaPolicy), trust, func(ref string) {
		if refs != nil {
			*refs = append(*refs, ref)
		}
	})
	mux.HandleFunc("/repos/acme/widget/git/ref/verlock/pr-4", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ref":"refs/verlock/pr-4","object":{"type":"commit","sha":"` + refSHA + `"}}`))
	})
	mux.HandleFunc("/repos/acme/widget/tarball/"+refSHA, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(tarBytes)
	})
	return httptest.NewServer(mux)
}

func installSource(mux *http.ServeMux, apiHead string, policyBody, trust []byte, onContent func(ref string)) {
	note := func(r *http.Request) {
		if onContent != nil {
			onContent(r.URL.Query().Get("ref"))
		}
	}
	mux.HandleFunc("/repos/acme/widget", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/repos/acme/widget" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`{"default_branch":"main"}`))
	})
	mux.HandleFunc("/repos/acme/widget/pulls/4/files", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`[{"filename":"main.go","status":"modified"},{"filename":".github/workflows/ci.yml","status":"modified"}]`))
	})
	mux.HandleFunc("/repos/acme/widget/pulls/4", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"number":4,"head":{"sha":"`+apiHead+`"},"base":{"sha":"`+baseSHA+`"}}`)
	})
	mux.HandleFunc("/repos/acme/widget/contents/.verlock/policy.yaml", func(w http.ResponseWriter, r *http.Request) {
		note(r)
		if r.URL.Query().Get("ref") != "main" {
			http.NotFound(w, r)
			return
		}
		writeContent(w, policyBody, blobSHA)
	})
	mux.HandleFunc("/repos/acme/widget/contents/.verlock/trusted-keys.json", func(w http.ResponseWriter, r *http.Request) {
		note(r)
		if r.URL.Query().Get("ref") != "main" {
			http.NotFound(w, r)
			return
		}
		writeContent(w, trust, "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee")
	})
}

func writeContent(w http.ResponseWriter, body []byte, sha string) {
	_, _ = io.WriteString(w, `{"type":"file","encoding":"base64","size":`+itoa(len(body))+`,"sha":"`+sha+`","content":"`+base64.StdEncoding.EncodeToString(body)+`"}`)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [16]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

func writeBundle(t *testing.T) (string, []byte) {
	t.Helper()
	pol, err := policy.Parse([]byte(ghaPolicy))
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)
	finish := start.Add(time.Minute)
	key, err := keys.Generate(keys.AlgEd25519)
	if err != nil {
		t.Fatal(err)
	}
	trust := mustTrust(t, key)
	st, files, err := attest.Build(attest.SignInput{
		Policy: pol, CommitSHA: headSHA, BaseSHA: baseSHA,
		StartedAt: start, FinishedAt: finish,
		PolicyBlob: blobSHA,
		Observations: []attest.Observation{{
			ID: "go/vet", Termination: "normal", ExitCode: 0,
			StartedAt: start, FinishedAt: finish,
			Stdout: []byte("ok\n"), Stderr: []byte{},
		}},
		Attempts: &attempt.Log{
			Scope: attempt.ScopePR, Repo: "acme/widget", PullRequest: 4,
			CommitSHA: headSHA, Count: 2, Failures: 1,
			History: []attempt.Entry{
				{N: 1, CommitSHA: headSHA, StartedAt: start.Format(time.RFC3339), FinishedAt: finish.Format(time.RFC3339), Outcome: attempt.OutcomeFailed, Detail: "<script>alert(1)</script>"},
				{N: 2, CommitSHA: headSHA, StartedAt: start.Format(time.RFC3339), FinishedAt: finish.Format(time.RFC3339), Outcome: attempt.OutcomePassed, Detail: "ok"},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	env, _, err := attest.SignStatement(st, key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := attest.WriteBundle(dir, env, files); err != nil {
		t.Fatal(err)
	}
	return dir, trust
}

func mustTrust(t *testing.T, key *keys.PrivateKey) []byte {
	t.Helper()
	b, err := json.Marshal(key.Document())
	if err != nil {
		t.Fatal(err)
	}
	return append(b, '\n')
}

func tarDir(t *testing.T, dir string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: "bundle/", Mode: 0o755, Typeflag: tar.TypeDir}); err != nil {
		t.Fatal(err)
	}
	err := filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		name := "bundle/" + filepath.ToSlash(rel)
		if info.IsDir() {
			return tw.WriteHeader(&tar.Header{Name: name + "/", Mode: 0o755, Typeflag: tar.TypeDir})
		}
		body, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			return err
		}
		_, err = tw.Write(body)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}
