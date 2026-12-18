package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadNamedRejectsEscapeAndSymlink(t *testing.T) {
	base := t.TempDir()
	parent := filepath.Dir(base)
	secret := filepath.Join(parent, "verlock-secret-outside")
	if err := os.WriteFile(secret, []byte("SECRET-VALUE"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(secret) })

	rel, err := filepath.Rel(base, secret)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := readNamed(base, rel); err == nil || !strings.Contains(err.Error(), "escapes") {
		t.Fatalf("escape: %v", err)
	}

	inside := filepath.Join(base, "real.txt")
	if err := os.WriteFile(inside, []byte("ok"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link.txt")
	if err := os.Symlink(inside, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readNamed(base, "link.txt"); err == nil {
		t.Fatal("symlink accepted")
	}
	got, err := readNamed(base, "real.txt")
	if err != nil || string(got) != "ok" {
		t.Fatalf("regular: %v %q", err, got)
	}
}
