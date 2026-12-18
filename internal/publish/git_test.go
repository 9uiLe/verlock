package publish

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestGitRefReplacesDedicatedRef(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	remote := filepath.Join(dir, "remote.git")
	cmd := exec.Command("git", "init", "--bare", remote)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("init: %v %s", err, out)
	}
	bundle := filepath.Join(dir, "bundle")
	if err := os.MkdirAll(filepath.Join(bundle, "artifacts"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bundle, "attestation.json"), []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	err := GitRef(context.Background(), Options{
		Git:    "git",
		Remote: remote,
		Ref:    "refs/verlock/pr-7",
		Dir:    bundle,
	})
	if err != nil {
		t.Fatal(err)
	}
	show := exec.Command("git", "--git-dir", remote, "ls-tree", "-r", "--name-only", "refs/verlock/pr-7")
	out, err := show.CombinedOutput()
	if err != nil {
		t.Fatalf("ls-tree: %v %s", err, out)
	}
	if !strings.Contains(string(out), "attestation.json") {
		t.Fatalf("tree %s", out)
	}
	if err := GitRef(context.Background(), Options{Remote: "https://user:token@github.com/acme/widget.git", Ref: "refs/verlock/pr-7", Dir: bundle}); err == nil {
		t.Fatal("embedded credentials were accepted")
	}
}
