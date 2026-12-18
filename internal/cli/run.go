package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/9uiLe/verlock/internal/attempt"
	"github.com/9uiLe/verlock/internal/commitsha"
	"github.com/9uiLe/verlock/internal/keys"
	"github.com/9uiLe/verlock/internal/runner"
	"github.com/9uiLe/verlock/internal/signer"
)

func cmdRun(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	opts := addRunFlags(fs)
	fs.Usage = func() {
		fmt.Fprint(stderr, `verlock run — fetch a pull request from GitHub and sign the policy checks

The commands come from .verlock/policy.yaml on the repository's default
branch. This command does not read a local .git directory.

The GitHub token is read from VERLOCK_GITHUB_TOKEN or GITHUB_TOKEN.
It is sent to the API and is not given to the check processes.

`)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 || *opts.repo == "" || (*opts.pr == 0 && *opts.sha == "") || (*opts.pr != 0 && *opts.sha != "") {
		fmt.Fprintln(stderr, "verlock: set --repo and exactly one of --pr or --sha")
		fs.Usage()
		return 2
	}
	if *opts.sha != "" && !commitsha.Valid(*opts.sha) {
		fmt.Fprintln(stderr, "verlock: --sha must be 40 or 64 lowercase hex characters")
		return 2
	}
	cfg, code := runConfig(opts, stderr)
	if code != 0 {
		return code
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	sig, err := openSigner(ctx, opts.signer, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "verlock: %v\n", err)
		return 1
	}
	cfg.Signer = sig
	result, err := runner.Run(ctx, cfg)
	if result.BundlePath != "" {
		fmt.Fprintf(stdout, "bundle: %s\ncommit: %s\nbase: %s\noutcome: %s\nkey: %s\nattempts: %d failures: %d\n",
			result.BundlePath, result.CommitSHA, result.BaseSHA, result.Outcome, result.KeyID, result.Attempts.Count, result.Attempts.Failures)
	}
	if err != nil {
		fmt.Fprintf(stderr, "verlock: %v\n", err)
		return 1
	}
	if result.Outcome != attempt.OutcomePassed {
		fmt.Fprintln(stderr, "verlock: checks did not pass")
		return 1
	}
	return 0
}

type runOpts struct {
	repo      *string
	pr        *int
	sha       *string
	out       *string
	api       *string
	home      *string
	realHome  *string
	seatbelt  *string
	developer *string
	pathEnv   *string
	user      *string
	pubRef    *string
	pubRemote *string
	git       *string
	socket    *string
	signer    signerFlags
}

type signerFlags struct {
	key      *string
	bin      *string
	label    *string
	protocol *string
}

func addRunFlags(fs *flag.FlagSet) runOpts {
	return runOpts{
		repo:      fs.String("repo", "", "GitHub repository owner/name"),
		pr:        fs.Int("pr", 0, "pull request number"),
		sha:       fs.String("sha", "", "commit SHA (40 or 64 lowercase hex), instead of --pr"),
		out:       fs.String("out", "", "bundle directory (default: under the verlock home)"),
		api:       fs.String("api", "https://api.github.com", "GitHub API base URL"),
		home:      fs.String("home", "", "verlock state directory (default: ~/.verlock)"),
		realHome:  fs.String("real-home", "", "CFFIXED_USER_HOME for check processes (default: the user home)"),
		seatbelt:  fs.String("seatbelt", "auto", "auto, on, or off"),
		developer: fs.String("developer-dir", "", "DEVELOPER_DIR, when set"),
		pathEnv:   fs.String("path", "", "PATH for check processes"),
		user:      fs.String("user", "", "USER for check processes"),
		pubRef:    fs.String("publish-ref", "", "git ref to replace with the bundle, for example refs/verlock/pr-1"),
		pubRemote: fs.String("publish-remote", "", "git remote for --publish-ref"),
		git:       fs.String("git", "git", "git executable used to publish"),
		socket:    fs.String("socket", "", "control socket denied by the test Seatbelt profile"),
		signer: signerFlags{
			key:      fs.String("key", "", "software test private key"),
			bin:      fs.String("signer-bin", "", "external signer executable, such as verlock-se-signer"),
			label:    fs.String("signer-label", "", "Secure Enclave key label passed to --signer-bin"),
			protocol: fs.String("signer-protocol", "raw", "raw or json"),
		},
	}
}

func runConfig(opts runOpts, stderr io.Writer) (runner.Config, int) {
	home := *opts.home
	if home == "" {
		userHome, err := os.UserHomeDir()
		if err != nil {
			fmt.Fprintf(stderr, "verlock: %v\n", err)
			return runner.Config{}, 1
		}
		home = filepath.Join(userHome, ".verlock")
	}
	real := *opts.realHome
	if real == "" {
		if userHome, err := os.UserHomeDir(); err == nil {
			real = userHome
		} else {
			real = home
		}
	}
	user := *opts.user
	if user == "" {
		user = os.Getenv("USER")
	}
	token := os.Getenv("VERLOCK_GITHUB_TOKEN")
	if token == "" {
		token = os.Getenv("GITHUB_TOKEN")
	}
	return runner.Config{
		Repo:          *opts.repo,
		PR:            *opts.pr,
		SHA:           *opts.sha,
		Home:          home,
		RealHome:      real,
		OutDir:        *opts.out,
		API:           *opts.api,
		Token:         token,
		Seatbelt:      *opts.seatbelt,
		DeveloperDir:  *opts.developer,
		PathEnv:       *opts.pathEnv,
		User:          user,
		PublishRef:    *opts.pubRef,
		PublishRemote: *opts.pubRemote,
		GitBinary:     *opts.git,
		SocketPath:    *opts.socket,
	}, 0
}

func openSigner(ctx context.Context, flags signerFlags, stderr io.Writer) (signer.Signer, error) {
	if *flags.key != "" && *flags.bin != "" {
		return nil, fmt.Errorf("set only one of --key or --signer-bin")
	}
	if *flags.key != "" {
		b, err := readFile(*flags.key, 1<<20)
		if err != nil {
			return nil, err
		}
		key, err := keys.ParseTestPrivateKey(b)
		if err != nil {
			return nil, err
		}
		fmt.Fprintln(stderr, "verlock: signing with a TEST software key, not a Secure Enclave key")
		return signer.Software{Key: key}, nil
	}
	if *flags.bin == "" {
		return nil, fmt.Errorf("set --key or --signer-bin")
	}
	if *flags.label == "" {
		return nil, fmt.Errorf("--signer-label is required with --signer-bin")
	}
	cfg := signer.ExecConfig{Protocol: *flags.protocol}
	switch *flags.protocol {
	case "", signer.ProtocolRaw:
		cfg.Protocol = signer.ProtocolRaw
		cfg.SignArgv = []string{*flags.bin, "sign", "--label", *flags.label}
		cfg.PubkeyArgv = []string{*flags.bin, "pubkey", "--label", *flags.label}
	case signer.ProtocolJSON:
		cfg.Argv = []string{*flags.bin, "--label", *flags.label}
	default:
		return nil, fmt.Errorf("signer protocol must be raw or json")
	}
	return signer.NewExec(ctx, cfg)
}
