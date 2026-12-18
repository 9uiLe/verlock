package policy_test

import (
	"testing"

	"github.com/9uiLe/verlock/internal/policy"
)

func TestZeroVerifiedPolicyIsRejected(t *testing.T) {
	var zero policy.VerifiedPolicy
	if zero.Issued() {
		t.Fatal("zero value must not count as issued")
	}
	if _, err := zero.Digest(); err == nil {
		t.Fatal("zero VerifiedPolicy produced a digest")
	}
	if _, err := zero.Resolve([]string{"a.py"}); err == nil {
		t.Fatal("zero VerifiedPolicy resolved a change set")
	}
	if _, ok := zero.Check("python/unit"); ok {
		t.Fatal("zero VerifiedPolicy returned a check")
	}
}

func TestParseMintsVerifiedPolicy(t *testing.T) {
	v, err := policy.Parse([]byte(`
version: 1
profiles:
  python:
    paths: ["**/*.py"]
    checks:
      - id: unit
        adapter: exit-code/v1
        command: ["pytest", "-q"]
        timeoutSeconds: 30
`))
	if err != nil {
		t.Fatal(err)
	}
	if !v.Issued() {
		t.Fatal("Parse did not issue a proof")
	}
	d, err := v.Digest()
	if err != nil || len(d) < len("sha256:")+64 {
		t.Fatalf("digest %q err %v", d, err)
	}
}
