// Package daemon serves a Unix socket that accepts a repository and a pull
// request or commit, and nothing else. The request cannot name a command,
// a filesystem path, or a pass flag.
package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"regexp"
	"time"

	"github.com/9uiLe/verlock/internal/github"
	"github.com/9uiLe/verlock/internal/jsonstrict"
	"github.com/9uiLe/verlock/internal/runner"
)

// MaxRequest is the largest accepted request body.
const MaxRequest = 4096

var shaRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Request is the only message the socket accepts.
type Request struct {
	Repo string
	PR   int
	SHA  string
}

type wire struct {
	Repo string `json:"repo"`
	PR   *int   `json:"pr,omitempty"`
	SHA  string `json:"sha,omitempty"`
}

// ParseRequest rejects unknown fields, extra JSON values, and oversized bodies.
func ParseRequest(b []byte) (Request, error) {
	if len(bytesTrim(b)) == 0 {
		return Request{}, errors.New("request is empty")
	}
	if len(b) > MaxRequest {
		return Request{}, errors.New("request exceeds 4096 bytes")
	}
	var msg wire
	if err := jsonstrict.Unmarshal(bytesTrim(b), &msg); err != nil {
		return Request{}, err
	}
	if _, _, err := github.ParseRepo(msg.Repo); err != nil {
		return Request{}, err
	}
	hasPR := msg.PR != nil
	hasSHA := msg.SHA != ""
	if hasPR == hasSHA {
		return Request{}, errors.New("request must set exactly one of pr or sha")
	}
	if hasSHA && !shaRE.MatchString(msg.SHA) {
		return Request{}, errors.New("sha must be 64 lowercase hex characters")
	}
	pr := 0
	if hasPR {
		pr = *msg.PR
		if pr < 1 || pr > 1_000_000_000 {
			return Request{}, errors.New("pull request number is invalid")
		}
	}
	return Request{Repo: msg.Repo, PR: pr, SHA: msg.SHA}, nil
}

func bytesTrim(b []byte) []byte {
	for len(b) > 0 && (b[0] == ' ' || b[0] == '\n' || b[0] == '\r' || b[0] == '\t') {
		b = b[1:]
	}
	for len(b) > 0 && (b[len(b)-1] == ' ' || b[len(b)-1] == '\n' || b[len(b)-1] == '\r' || b[len(b)-1] == '\t') {
		b = b[:len(b)-1]
	}
	return b
}

// Response is the socket reply.
type Response struct {
	OK         bool   `json:"ok"`
	BundlePath string `json:"bundlePath,omitempty"`
	CommitSHA  string `json:"commitSHA,omitempty"`
	BaseSHA    string `json:"baseSHA,omitempty"`
	KeyID      string `json:"keyID,omitempty"`
	Outcome    string `json:"outcome,omitempty"`
	Error      string `json:"error,omitempty"`
}

// Config is the daemon's fixed runner settings. Per-request fields are overwritten.
type Config struct {
	Base  runner.Config
	Allow []string
}

// Serve accepts connections until ctx is canceled or ln is closed.
func Serve(ctx context.Context, ln net.Listener, cfg Config) error {
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		handle(ctx, conn, cfg)
	}
}

func handle(ctx context.Context, conn net.Conn, cfg Config) {
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf, err := io.ReadAll(io.LimitReader(conn, MaxRequest+1))
	if err != nil {
		writeResp(conn, Response{Error: "cannot read request"})
		return
	}
	req, err := ParseRequest(buf)
	if err != nil {
		writeResp(conn, Response{Error: err.Error()})
		return
	}
	if len(cfg.Allow) > 0 && !allowed(cfg.Allow, req.Repo) {
		writeResp(conn, Response{Error: "repository is not allowed"})
		return
	}
	runCfg := cfg.Base
	runCfg.Repo = req.Repo
	runCfg.PR = req.PR
	runCfg.SHA = req.SHA
	result, err := runner.Run(ctx, runCfg)
	resp := Response{
		BundlePath: result.BundlePath,
		CommitSHA:  result.CommitSHA,
		BaseSHA:    result.BaseSHA,
		KeyID:      result.KeyID,
		Outcome:    result.Outcome,
	}
	if err != nil {
		resp.Error = err.Error()
		writeResp(conn, resp)
		return
	}
	resp.OK = true
	writeResp(conn, resp)
}

func allowed(list []string, repo string) bool {
	for _, item := range list {
		if item == repo {
			return true
		}
	}
	return false
}

func writeResp(conn net.Conn, resp Response) {
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	enc := json.NewEncoder(conn)
	_ = enc.Encode(resp)
}

// Listen prepares a socket. An existing symlink is refused. A leftover socket is replaced.
func Listen(path string) (net.Listener, error) {
	if path == "" {
		return nil, errors.New("socket path is empty")
	}
	if st, err := os.Lstat(path); err == nil {
		if st.Mode()&os.ModeSymlink != 0 {
			return nil, errors.New("socket path is a symlink")
		}
		if st.Mode()&os.ModeSocket == 0 {
			return nil, errors.New("socket path exists and is not a socket")
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	if err := os.MkdirAll(dirOf(path), 0o700); err != nil {
		return nil, err
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}

func dirOf(path string) string {
	for i := len(path) - 1; i >= 0; i-- {
		if path[i] == '/' {
			if i == 0 {
				return "/"
			}
			return path[:i]
		}
	}
	return "."
}
