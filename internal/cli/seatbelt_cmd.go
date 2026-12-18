package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"

	"github.com/9uiLe/verlock/internal/seatbelt"
)

func cmdSeatbeltProfile(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("seatbelt-profile", flag.ContinueOnError)
	fs.SetOutput(stderr)
	kind := fs.String("kind", "ai", "ai or test")
	home := fs.String("home", "", "user home (default: the current user home)")
	state := fs.String("verlock-home", "", "verlock state directory (default: <home>/.verlock)")
	socket := fs.String("socket", "", "control socket (default: <verlock-home>/verlock.sock)")
	fs.Usage = func() {
		fmt.Fprint(stderr, `verlock seatbelt-profile — print a macOS Seatbelt profile

The profile is generated in this process. It is not applied until
verlock ai-exec or a macOS test run passes it to sandbox-exec.

`)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fs.Usage()
		return 2
	}
	paths, err := seatbeltPaths(*home, *state, *socket)
	if err != nil {
		fmt.Fprintf(stderr, "verlock: %v\n", err)
		return 2
	}
	text, err := seatbelt.Generate(seatbelt.Kind(*kind), paths)
	if err != nil {
		fmt.Fprintf(stderr, "verlock: %v\n", err)
		return 2
	}
	fmt.Fprint(stdout, text)
	return 0
}

func cmdAIExec(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ai-exec", flag.ContinueOnError)
	fs.SetOutput(stderr)
	home := fs.String("home", "", "user home")
	state := fs.String("verlock-home", "", "verlock state directory")
	socket := fs.String("socket", "", "control socket")
	fs.Usage = func() {
		fmt.Fprint(stderr, `verlock ai-exec — run a command under the AI Seatbelt profile

Usage: verlock ai-exec [flags] -- command [args...]

On macOS this execs sandbox-exec. It does not use a shell.

`)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	cmd := fs.Args()
	if len(cmd) == 0 {
		fs.Usage()
		return 2
	}
	if runtime.GOOS != "darwin" {
		fmt.Fprintln(stderr, "verlock: ai-exec requires macOS sandbox-exec")
		return 2
	}
	sandbox, err := exec.LookPath("sandbox-exec")
	if err != nil {
		fmt.Fprintln(stderr, "verlock: sandbox-exec was not found")
		return 2
	}
	paths, err := seatbeltPaths(*home, *state, *socket)
	if err != nil {
		fmt.Fprintf(stderr, "verlock: %v\n", err)
		return 2
	}
	text, err := seatbelt.Generate(seatbelt.KindAI, paths)
	if err != nil {
		fmt.Fprintf(stderr, "verlock: %v\n", err)
		return 2
	}
	f, err := os.CreateTemp("", "verlock-ai-*.sbpl")
	if err != nil {
		fmt.Fprintf(stderr, "verlock: %v\n", err)
		return 1
	}
	path := f.Name()
	defer os.Remove(path)
	if _, err := f.WriteString(text); err != nil {
		f.Close()
		fmt.Fprintf(stderr, "verlock: %v\n", err)
		return 1
	}
	if err := f.Close(); err != nil {
		fmt.Fprintf(stderr, "verlock: %v\n", err)
		return 1
	}
	argv := append([]string{sandbox, "-f", path}, cmd...)
	proc := exec.Command(argv[0], argv[1:]...)
	proc.Stdin = os.Stdin
	proc.Stdout = stdout
	proc.Stderr = stderr
	err = proc.Run()
	if err == nil {
		return 0
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return exit.ExitCode()
	}
	fmt.Fprintf(stderr, "verlock: %v\n", err)
	return 1
}

func seatbeltPaths(home, state, socket string) (seatbelt.Paths, error) {
	if home == "" {
		var err error
		home, err = os.UserHomeDir()
		if err != nil {
			return seatbelt.Paths{}, err
		}
	}
	if state == "" {
		state = strings.TrimRight(home, "/") + "/.verlock"
	}
	if socket == "" {
		socket = strings.TrimRight(state, "/") + "/verlock.sock"
	}
	return seatbelt.Paths{Home: home, VerlockHome: state, Socket: socket}, nil
}
