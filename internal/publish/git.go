// Package publish pushes a bundle directory to a dedicated git ref.
// The ref is replaced. The source repository's checkout is not used.
package publish

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

var refRE = regexp.MustCompile(`^refs/verlock/[A-Za-z0-9][A-Za-z0-9._/-]{0,200}$`)

// Options selects the orphan ref update. Token is passed to Git through
// an askpass helper's environment, not on the command line and not inside the remote URL.
type Options struct {
	Git     string
	Remote  string
	Ref     string
	Dir     string
	Token   string
	WorkDir string
}

// GitRef publishes Dir to Ref.
func GitRef(ctx context.Context, opt Options) error {
	if opt.Git == "" {
		opt.Git = "git"
	}
	if !refRE.MatchString(opt.Ref) || strings.Contains(opt.Ref, "..") || strings.Contains(opt.Ref, "//") || strings.HasSuffix(opt.Ref, ".lock") {
		return errors.New("publish ref must look like refs/verlock/pr-1")
	}
	if err := validateRemote(opt.Remote); err != nil {
		return err
	}
	if opt.Dir == "" {
		return errors.New("publish directory is empty")
	}
	work := opt.WorkDir
	if work == "" {
		var err error
		work, err = os.MkdirTemp("", "verlock-publish-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(work)
	}
	repo := filepath.Join(work, "repo")
	if err := os.MkdirAll(repo, 0o700); err != nil {
		return err
	}
	if err := copyTree(opt.Dir, repo); err != nil {
		return err
	}
	askpass := ""
	if opt.Token != "" {
		var err error
		askpass, err = writeAskpass(work)
		if err != nil {
			return err
		}
	}
	env := []string{
		"PATH=" + pathEnv(),
		"HOME=" + work,
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_SYSTEM=/dev/null",
		"GIT_TERMINAL_PROMPT=0",
		"LANG=C",
	}
	if askpass != "" {
		env = append(env, "GIT_ASKPASS="+askpass, "VERLOCK_ASKPASS_TOKEN="+opt.Token)
	}
	run := func(args ...string) error {
		cmd := exec.CommandContext(ctx, opt.Git, args...)
		cmd.Dir = repo
		cmd.Env = env
		var stderr bytes.Buffer
		cmd.Stdout = io.Discard
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			msg := strings.TrimSpace(stderr.String())
			if opt.Token != "" {
				msg = strings.ReplaceAll(msg, opt.Token, "[redacted]")
			}
			if len(msg) > 300 {
				msg = msg[:300]
			}
			return fmt.Errorf("git %s: %s", args[0], msg)
		}
		return nil
	}
	steps := [][]string{
		{"init"},
		{"-c", "user.email=verlock@localhost", "-c", "user.name=verlock", "add", "-A"},
		{"-c", "user.email=verlock@localhost", "-c", "user.name=verlock", "commit", "-m", "verlock attestation"},
		{"push", "--force", opt.Remote, "HEAD:" + opt.Ref},
	}
	for _, step := range steps {
		if err := run(step...); err != nil {
			return err
		}
	}
	return nil
}

func validateRemote(remote string) error {
	if remote == "" || strings.ContainsAny(remote, "\n\r \t") || strings.ContainsRune(remote, 0) {
		return errors.New("publish remote is invalid")
	}
	if strings.Contains(remote, "@") && !strings.HasPrefix(remote, "file://") && !strings.HasPrefix(remote, "/") {
		// userinfo in https://token@host or git@host. Reject https userinfo.
		// ssh git@host is a username, not a token. Allow git@ and ssh:// without a password.
		if strings.HasPrefix(remote, "https://") || strings.HasPrefix(remote, "http://") {
			return errors.New("publish remote must not embed credentials")
		}
	}
	switch {
	case strings.HasPrefix(remote, "https://"), strings.HasPrefix(remote, "file://"), strings.HasPrefix(remote, "ssh://"), strings.HasPrefix(remote, "git@"):
		return nil
	case strings.HasPrefix(remote, "/"):
		return nil
	default:
		return errors.New("publish remote must be https, ssh, file, or an absolute path")
	}
}

func writeAskpass(dir string) (string, error) {
	path := filepath.Join(dir, "askpass")
	script := "#!/bin/sh\ncase \"$1\" in\n*Username*) printf '%s\\n' x-access-token ;;\n*) printf '%s\\n' \"$VERLOCK_ASKPASS_TOKEN\" ;;\nesac\n"
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
		return "", err
	}
	return path, nil
}

func pathEnv() string {
	path := os.Getenv("PATH")
	if path == "" || strings.ContainsAny(path, "\n\r\x00") {
		return "/usr/bin:/bin"
	}
	return path
}

func copyTree(src, dst string) error {
	return filepath.Walk(src, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		if !filepath.IsLocal(rel) {
			return errors.New("bundle path escapes the directory")
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return errors.New("bundle contains a symlink")
		}
		target := filepath.Join(dst, rel)
		if info.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		if !info.Mode().IsRegular() {
			return errors.New("bundle contains a non-regular file")
		}
		in, err := os.Open(path)
		if err != nil {
			return err
		}
		defer in.Close()
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		out, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(out, in)
		closeErr := out.Close()
		if copyErr != nil {
			return copyErr
		}
		return closeErr
	})
}
