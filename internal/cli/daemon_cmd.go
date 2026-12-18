package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/9uiLe/verlock/internal/daemon"
)

func cmdDaemon(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("daemon", flag.ContinueOnError)
	fs.SetOutput(stderr)
	opts := addRunFlags(fs)
	var allow multiFlag
	fs.Var(&allow, "allow-repo", "repository the socket may run (repeatable; default is any repo)")
	fs.Usage = func() {
		fmt.Fprint(stderr, `verlock daemon — run the local runner from a Unix socket

The socket accepts only {"repo","pr"} or {"repo","sha"}. It does not accept
a command, a path, or a pass flag. The signer and GitHub token are the
daemon's, not the client's.

`)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 || *opts.pr != 0 || *opts.sha != "" || *opts.repo != "" {
		fmt.Fprintln(stderr, "verlock: daemon does not take --repo, --pr, or --sha")
		return 2
	}
	cfg, code := runConfig(opts, stderr)
	if code != 0 {
		return code
	}
	if cfg.SocketPath == "" {
		cfg.SocketPath = filepath.Join(cfg.Home, "verlock.sock")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	sig, err := openSigner(ctx, opts.signer, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "verlock: %v\n", err)
		return 1
	}
	cfg.Signer = sig
	ln, err := daemon.Listen(cfg.SocketPath)
	if err != nil {
		fmt.Fprintf(stderr, "verlock: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "listening: %s\n", cfg.SocketPath)
	if err := daemon.Serve(ctx, ln, daemon.Config{Base: cfg, Allow: allow}); err != nil {
		fmt.Fprintf(stderr, "verlock: %v\n", err)
		return 1
	}
	return 0
}

type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}
