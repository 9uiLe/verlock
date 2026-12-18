package attest

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/9uiLe/verlock/internal/canonjson"
	"github.com/9uiLe/verlock/internal/keys"
	"github.com/9uiLe/verlock/internal/policy"
)

const gitPolicy = `
version: 1
failOnEmptyMatch: true
sensitivePaths: [".verlock/**"]
profiles:
  app:
    paths: ["a.txt"]
    checks:
      - id: build
        adapter: exit-code/v1
        command: ["true"]
        timeoutSeconds: 30
`

func TestGitCommitSubjectUsesSHA1OrSHA256(t *testing.T) {
	const (
		sha1   = "0123456789abcdef0123456789abcdef01234567"
		base1  = "fedcba9876543210fedcba9876543210fedcba98"
		sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
		base64 = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
	)
	pol, err := policy.Parse([]byte(gitPolicy))
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	finish := start.Add(time.Minute)
	obs := Observation{
		ID: "app/build", Termination: "normal", ExitCode: 0,
		StartedAt: start, FinishedAt: finish,
		Stdout: []byte("ok\n"), Stderr: []byte{},
	}
	for _, tc := range []struct {
		name, head, base, alg string
	}{
		{"sha1", sha1, base1, "sha1"},
		{"sha256", sha256, base64, "sha256"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st, _, err := Build(SignInput{
				Policy: pol, CommitSHA: tc.head, BaseSHA: tc.base,
				StartedAt: start, FinishedAt: finish, Observations: []Observation{obs},
			})
			if err != nil {
				t.Fatal(err)
			}
			if st.Subject[0].Name != GitCommitName {
				t.Fatalf("subject[0] %s", st.Subject[0].Name)
			}
			switch tc.alg {
			case "sha1":
				if st.Subject[0].Digest.SHA1 != tc.head || st.Subject[0].Digest.SHA256 != "" {
					t.Fatalf("%+v", st.Subject[0].Digest)
				}
			case "sha256":
				if st.Subject[0].Digest.SHA256 != tc.head || st.Subject[0].Digest.SHA1 != "" {
					t.Fatalf("%+v", st.Subject[0].Digest)
				}
			}
			for _, sub := range st.Subject[1:] {
				if sub.Digest.SHA1 != "" || len(sub.Digest.SHA256) != 64 {
					t.Fatalf("artifact digest %+v", sub)
				}
			}
			if code := verifyBundle(t, pol, st, tc.head, tc.base, start); code != 0 {
				t.Fatalf("verify exit %d", code)
			}
		})
	}
	for _, bad := range []string{"abc", sha1[:39], stringsToUpper(sha1), sha256 + "aa"} {
		_, _, err := Build(SignInput{
			Policy: pol, CommitSHA: bad, BaseSHA: sha1,
			StartedAt: start, FinishedAt: finish, Observations: []Observation{obs},
		})
		if err == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
}

func TestLegacyBundleWithoutGitSubjectStillVerifies(t *testing.T) {
	const (
		sha1  = "0123456789abcdef0123456789abcdef01234567"
		base1 = "fedcba9876543210fedcba9876543210fedcba98"
	)
	pol, err := policy.Parse([]byte(gitPolicy))
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	finish := start.Add(time.Minute)
	st, _, err := Build(SignInput{
		Policy: pol, CommitSHA: sha1, BaseSHA: base1,
		StartedAt: start, FinishedAt: finish,
		Observations: []Observation{{
			ID: "app/build", Termination: "normal", ExitCode: 0,
			StartedAt: start, FinishedAt: finish,
			Stdout: []byte("ok\n"), Stderr: []byte{},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	st.Subject = st.Subject[1:]
	if code := verifyBundle(t, pol, st, sha1, base1, start); code != 0 {
		t.Fatalf("legacy verify exit %d", code)
	}
	st.Subject = append([]Subject{{
		Name:   GitCommitName,
		Digest: Digest{SHA256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"},
	}}, st.Subject...)
	if code := verifyBundle(t, pol, st, sha1, base1, start); code == 0 {
		t.Fatal("sha256 digest was accepted for a 40-character commit")
	}
}

func verifyBundle(t *testing.T, pol policy.VerifiedPolicy, st Statement, head, base string, start time.Time) int {
	t.Helper()
	key, err := keys.Generate(keys.AlgEd25519)
	if err != nil {
		t.Fatal(err)
	}
	env, _, err := SignStatement(st, key)
	if err != nil {
		t.Fatal(err)
	}
	_, files, err := Build(SignInput{
		Policy: pol, CommitSHA: head, BaseSHA: base,
		StartedAt: start, FinishedAt: start.Add(time.Minute),
		Observations: []Observation{{
			ID: "app/build", Termination: "normal", ExitCode: 0,
			StartedAt: start, FinishedAt: start.Add(time.Minute),
			Stdout: []byte("ok\n"), Stderr: []byte{},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := WriteBundle(dir, env, files); err != nil {
		t.Fatal(err)
	}
	trust, err := canonjson.Marshal(key.Document())
	if err != nil {
		t.Fatal(err)
	}
	trustPath := filepath.Join(dir, "trust.json")
	polPath := filepath.Join(dir, "policy.yaml")
	if err := os.WriteFile(trustPath, append(trust, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(polPath, []byte(gitPolicy), 0o644); err != nil {
		t.Fatal(err)
	}
	v := Verify(Options{
		BundleDir: dir, PolicyPath: polPath, TrustPath: trustPath,
		ExpectedCommit: head, ExpectedBase: base,
		Changed: []byte("a.txt\n"), HasChanged: true,
		Now: start.Add(time.Minute + time.Second),
	})
	rep := MatchVerdict(v, reportHandler{})
	if rep == nil || rep.OK {
		if rep != nil && rep.OK {
			return 0
		}
	}
	if rep != nil && rep.OK {
		return 0
	}
	return 1
}

type reportHandler struct{}

func (reportHandler) VerifiedPass(v VerifiedPass) *Report { return v.Report() }
func (reportHandler) VerifiedNeedsHumanReview(v VerifiedNeedsHumanReview) *Report {
	return v.Report()
}
func (reportHandler) FailedVerification(v FailedVerification) *Report { return v.Report() }
func (reportHandler) OfflineVerified(v OfflineVerified) *Report       { return v.Report() }

func stringsToUpper(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'a' && c <= 'z' {
			b[i] = c - 'a' + 'A'
		}
	}
	return string(b)
}
