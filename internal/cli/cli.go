// Package cli is the verlock command line.
package cli

import (
	"fmt"
	"io"

	"github.com/9uiLe/verlock/internal/version"
)

const rootUsage = `verlock ` + version.Version + ` — local attestation runner and offline verifier

Usage:
  verlock run --repo owner/name (--pr N | --sha SHA) --key <private.key> [flags]
  verlock daemon --key <private.key> [--socket PATH] [flags]
  verlock verify --bundle <dir> --policy <path> --trust <trusted-keys.json> [flags]
  verlock gha-verify --repo owner/name (--pr N | --sha SHA) [flags]
  verlock ci-plan --event pull_request|push|workflow_dispatch [flags]
  verlock workflow-check [dir]
  verlock seatbelt-profile --kind ai|test [flags]
  verlock ai-exec -- <command> [args...]
  verlock keygen --alg ecdsa-p256|ed25519 --out <dir>
  verlock sign --key <private.key> --policy <path> --run <run.json> --out <dir> [flags]
  verlock version

run fetches the pull request or commit from the GitHub API, executes the
commands in the default-branch policy, and writes a signed bundle.
daemon accepts only {"repo","pr"} or {"repo","sha"} on a Unix socket.

keygen and sign write software test keys. They are not Secure Enclave keys.
Pass --signer-bin to use the macOS Secure Enclave helper instead.

verify checks a signed bundle offline. It does not query GitHub, so a pass
does not say the pull request is currently mergeable or up to date.

gha-verify is the GitHub Actions entry point. It reads the default-branch
policy and trust file, the API changed-file list, and a refs/verlock bundle.
It does not check out the pull request.

ci-plan and workflow-check are development helpers for this repository's
own spot-check workflow. They do not decide an attestation verdict.
`

// Main runs the CLI and returns the process exit code.
func Main(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, rootUsage)
		return 2
	}
	switch args[0] {
	case "help", "-h", "--help":
		fmt.Fprint(stdout, rootUsage)
		return 0
	case "version", "-version", "--version":
		fmt.Fprintln(stdout, "verlock "+version.Version)
		return 0
	case "verify":
		return cmdVerify(args[1:], stdout, stderr)
	case "gha-verify":
		return cmdGHAVerify(args[1:], stdout, stderr)
	case "ci-plan":
		return cmdCIPlan(args[1:], stdout, stderr)
	case "workflow-check":
		return cmdWorkflowCheck(args[1:], stdout, stderr)
	case "run":
		return cmdRun(args[1:], stdout, stderr)
	case "daemon":
		return cmdDaemon(args[1:], stdout, stderr)
	case "seatbelt-profile":
		return cmdSeatbeltProfile(args[1:], stdout, stderr)
	case "ai-exec":
		return cmdAIExec(args[1:], stdout, stderr)
	case "keygen":
		return cmdKeygen(args[1:], stdout, stderr)
	case "sign":
		return cmdSign(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n%s", args[0], rootUsage)
		return 2
	}
}
