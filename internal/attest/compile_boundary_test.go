package attest

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestProofAndVerdictBoundariesFailToCompile(t *testing.T) {
	root := moduleRoot(t)
	t.Run("unexported policy field", func(t *testing.T) {
		src := `package main
import "github.com/9uiLe/verlock/internal/policy"
func main() {
    v := policy.VerifiedPolicy{}
    _ = v.p
}
`
		errText := compileFail(t, root, src)
		if !strings.Contains(errText, "p undefined") && !strings.Contains(errText, "v.p undefined") && !strings.Contains(errText, "unexported") {
			t.Fatalf("expected an unexported-field error, got:\n%s", errText)
		}
	})
	t.Run("incomplete verdict handler", func(t *testing.T) {
		src := `package main
import "github.com/9uiLe/verlock/internal/attest"
type incomplete struct{}
func (incomplete) VerifiedPass(attest.VerifiedPass) int { return 0 }
func main() {
    var h attest.VerdictHandler[int] = incomplete{}
    _ = h
}
`
		errText := compileFail(t, root, src)
		if !strings.Contains(errText, "VerifiedNeedsHumanReview") && !strings.Contains(errText, "does not implement") {
			t.Fatalf("expected a missing-method error, got:\n%s", errText)
		}
	})
	t.Run("complete handler compiles", func(t *testing.T) {
		src := `package main
import "github.com/9uiLe/verlock/internal/attest"
type complete struct{}
func (complete) VerifiedPass(attest.VerifiedPass) int { return 0 }
func (complete) VerifiedNeedsHumanReview(attest.VerifiedNeedsHumanReview) int { return 0 }
func (complete) FailedVerification(attest.FailedVerification) int { return 1 }
func (complete) OfflineVerified(attest.OfflineVerified) int { return 0 }
func main() {
    var h attest.VerdictHandler[int] = complete{}
    _ = attest.MatchVerdict(nil, h)
}
`
		if errText := compileFail(t, root, src); errText != "" {
			t.Fatal(errText)
		}
	})
}

func compileFail(t *testing.T, root, src string) string {
	t.Helper()
	dir, err := os.MkdirTemp(root, ".compilechk-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("go", "build", "-o", filepath.Join(dir, "out"), ".")
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out)
	}
	return ""
}

func moduleRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found")
		}
		dir = parent
	}
}
