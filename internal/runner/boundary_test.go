package runner

import (
	"strings"
	"testing"

	"github.com/9uiLe/verlock/internal/policy"
)

func TestEnvironmentDoesNotInheritCaller(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "super-secret-token")
	env, err := Environment(EnvSpec{
		Path:       "/usr/bin:/bin",
		Home:       "/tmp/work/home",
		RealHome:   "/Users/ada",
		GradleHome: "/tmp/work/gradle",
		Tmp:        "/tmp/work/tmp",
		User:       "ada",
	})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(env, "\n")
	for _, needle := range []string{"GITHUB_TOKEN", "super-secret-token", "CFFIXED_USER_HOME=/Users/ada", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1", "GRADLE_USER_HOME=/tmp/work/gradle", "HOME=/tmp/work/home"} {
		if !strings.Contains(joined, needle) && needle != "GITHUB_TOKEN" && needle != "super-secret-token" {
			t.Fatalf("missing %s\n%s", needle, joined)
		}
		if needle == "GITHUB_TOKEN" || needle == "super-secret-token" {
			if strings.Contains(joined, needle) {
				t.Fatalf("leaked %s\n%s", needle, joined)
			}
		}
	}
	argv, err := CommandArgv([]string{"./bin/check", "--junit"}, "/tmp/test.sbpl")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(argv, "\x00") != "sandbox-exec\x00-f\x00/tmp/test.sbpl\x00./bin/check\x00--junit" {
		t.Fatalf("%q", argv)
	}
	if _, err := CommandArgv([]string{"sh", "-c", "echo hi"}, ""); err != nil {
		t.Fatal(err)
	}
}

func TestZeroProofsAreRejected(t *testing.T) {
	var source FetchedSourceProof
	if source.Issued() {
		t.Fatal("zero source proof")
	}
	if _, err := ResolvedChecks(source); err == nil {
		t.Fatal("resolved a zero proof")
	}
	var exec ExecutionProof
	if _, _, _, err := Assemble(t.Context(), exec, nil); err == nil {
		t.Fatal("assembled a zero execution proof")
	}
	_, err := Accept(FetchInput{Repo: "acme/widget", Head: "abcd", Base: "abcd", BlobSHA: "abcd", Root: t.TempDir(), PolicyYAML: []byte("version: 1\n")})
	if err == nil {
		t.Fatal("accepted a short SHA")
	}
	_ = policy.VerifiedPolicy{}
}
