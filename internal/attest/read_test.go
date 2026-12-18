package attest

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReadRegularRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "secret")
	if err := os.WriteFile(target, []byte("SECRET-VALUE"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "report")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadRegularLimited(link, 1<<20); err == nil || err.Error() != "not a regular file" {
		t.Fatalf("symlink read: %v", err)
	}
	got, err := ReadRegularLimited(target, 1<<20)
	if err != nil || string(got) != "SECRET-VALUE" {
		t.Fatalf("regular read: %v %q", err, got)
	}
}

func TestArtifactPathRejectsEscape(t *testing.T) {
	if _, err := artifactPath(t.TempDir(), "checks/../secret"); err == nil {
		t.Fatal("accepted traversal")
	}
	if _, err := artifactPath(t.TempDir(), "checks/python/unit/report"); err != nil {
		t.Fatal(err)
	}
}
